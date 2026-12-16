/**
 * portify-pack Zero-Dependency Multi-Era Binary Probes, Lossless CRLF & Clean-Room Patchers (v2.0.0)
 *
 * Operates purely on Uint8Array slices (zero Node fs dependency) so the exact same
 * preflight checks and byte transforms run in Chrome Android, Web Workers, and Node CI tests.
 */

import { crc32 } from "./zip-codec.mjs";

const PE_DRM_SECTIONS = {
  ".bind": "SteamStub DRM (.bind section)",
  ".vmp0": "VMProtect DRM",
  ".vmp1": "VMProtect DRM",
  ".vmp2": "VMProtect DRM",
  ".themida": "Themida/WinLicense DRM",
  ".winlice": "Themida/WinLicense DRM",
  ".enigma1": "Enigma Protector DRM",
  ".enigma2": "Enigma Protector DRM",
  ".arch": "Denuvo Anti-Tamper (.arch)",
  ".denuvo": "Denuvo Anti-Tamper",
};

function readAscii(u8, start, end) {
  let out = "";
  const lim = Math.min(u8.length, end);
  for (let i = start; i < lim; i++) out += String.fromCharCode(u8[i]);
  return out;
}

export function detectPeDrm(bytes) {
  if (!bytes || bytes.length < 64) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (dv.getUint16(0, true) !== 0x5a4d) return null;
  const peOff = dv.getUint32(60, true);
  if (peOff + 24 > bytes.length || readAscii(bytes, peOff, peOff + 4) !== "PE\0\0") return null;

  const numSections = dv.getUint16(peOff + 6, true);
  const optSize = dv.getUint16(peOff + 20, true);
  const secOff = peOff + 24 + optSize;
  const markers = [];

  for (let i = 0; i < Math.min(numSections, 96); i++) {
    const off = secOff + i * 40;
    if (off + 8 > bytes.length) break;
    const name = readAscii(bytes, off, off + 8).replace(/\0.*$/, "").trim().toLowerCase();
    if (PE_DRM_SECTIONS[name] && !markers.includes(PE_DRM_SECTIONS[name])) {
      markers.push(PE_DRM_SECTIONS[name]);
    }
  }
  return markers;
}

export function detectGodotPck(bytes) {
  if (!bytes || bytes.length < 24) return null;
  if (readAscii(bytes, 0, 4) !== "GDPC") return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const packFormat = dv.getUint32(4, true);
  const major = dv.getUint32(8, true);
  const minor = dv.getUint32(12, true);
  const patch = dv.getUint32(16, true);
  const packFlags = packFormat >= 2 ? dv.getUint32(20, true) : 0;
  return {
    packFormat,
    engineVersion: `${major}.${minor}.${patch}`,
    major,
    minor,
    patch,
    encrypted: (packFlags & 1) !== 0,
  };
}

/**
 * Carve an embedded Godot PCK (`GDPC`) appended to the tail of a self-contained Windows/Linux executable.
 * Footer format: `[uint64_le pck_size][4-byte "GDPC"]` at EOF.
 */
export function carveEmbeddedGodotPck(exeBytes) {
  if (!exeBytes || exeBytes.length < 36) return null;
  const len = exeBytes.length;
  if (readAscii(exeBytes, len - 4, len) !== "GDPC") return null;
  const dv = new DataView(exeBytes.buffer, exeBytes.byteOffset, exeBytes.byteLength);
  const pckSize = Number(dv.getBigUint64(len - 12, true));
  const pckStart = len - 12 - pckSize;
  if (pckSize < 24 || pckStart < 0 || pckStart + pckSize > len - 12) return null;
  const pckSlice = exeBytes.subarray(pckStart, pckStart + pckSize);
  const info = detectGodotPck(pckSlice);
  if (!info) return null;
  return { info, bytes: new Uint8Array(pckSlice) };
}

export function detectGameMakerMode(bytes) {
  if (!bytes || bytes.length < 24 || readAscii(bytes, 0, 4) !== "FORM") return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 8;
  let hasGen8 = false;
  let bytecodeVersion = null;
  let codeChunkSize = 0;
  let codeEntryCount = 0;
  let chunks = 0;

  while (pos + 8 <= bytes.length && chunks < 64) {
    const tag = readAscii(bytes, pos, pos + 4);
    const size = dv.getUint32(pos + 4, true);
    const dataPos = pos + 8;
    chunks++;
    if (tag === "GEN8" && size >= 4 && dataPos + 4 <= bytes.length) {
      hasGen8 = true;
      bytecodeVersion = bytes[dataPos + 1];
    } else if (tag === "CODE") {
      codeChunkSize = size;
      if (size >= 4 && dataPos + 4 <= bytes.length) {
        codeEntryCount = dv.getUint32(dataPos, true);
      }
    }
    if (size === 0 && pos + 8 >= bytes.length) break;
    pos = dataPos + size;
  }
  if (!hasGen8) return null;
  const isYyc = codeChunkSize < 4 || codeEntryCount === 0;
  return { mode: isYyc ? "yyc" : "vm", bytecodeVersion, codeEntryCount };
}

export function detectUnityEncryptedMetadata(bytes) {
  if (!bytes || bytes.length < 4) return false;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return dv.getUint32(0, true) !== 0xfab11baf;
}

export function detectN64Format(bytes) {
  if (!bytes || bytes.length < 4) return null;
  if (bytes[0] === 0x80 && bytes[1] === 0x37 && bytes[2] === 0x12 && bytes[3] === 0x40) return "z64";
  if (bytes[0] === 0x37 && bytes[1] === 0x80 && bytes[2] === 0x40 && bytes[3] === 0x12) return "v64";
  if (bytes[0] === 0x40 && bytes[1] === 0x12 && bytes[2] === 0x37 && bytes[3] === 0x80) return "n64";
  return null;
}

export function byteswapN64ToZ64(bytes) {
  const fmt = detectN64Format(bytes);
  if (fmt === "z64" || !fmt) return { converted: false, format: fmt, bytes };
  const out = new Uint8Array(bytes.length);
  if (fmt === "v64") {
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      out[i] = bytes[i + 1];
      out[i + 1] = bytes[i];
    }
    if (bytes.length % 2 === 1) out[bytes.length - 1] = bytes[bytes.length - 1];
    return { converted: true, format: "v64", bytes: out };
  }
  for (let i = 0; i + 3 < bytes.length; i += 4) {
    out[i] = bytes[i + 3];
    out[i + 1] = bytes[i + 2];
    out[i + 2] = bytes[i + 1];
    out[i + 3] = bytes[i];
  }
  return { converted: true, format: "n64", bytes: out };
}

/**
 * Detect console optical disc sector geometry (`CD001`) and platform signature from a header slice (>= 40 KB).
 */
export function detectDiscGeometry(headBytes) {
  if (!headBytes || headBytes.length < 0x20) return null;
  const ascii0 = readAscii(headBytes, 0, Math.min(headBytes.length, 0x120));
  if (ascii0.startsWith("CISO")) return { platform: "PSP CSO", geometry: "Compressed CSO", offset: 0 };
  if (ascii0.startsWith("MComprHD")) return { platform: "CHD Disc Archive", geometry: "MComprHD", offset: 0 };
  if (headBytes.length >= 0x20) {
    const dv = new DataView(headBytes.buffer, headBytes.byteOffset, headBytes.byteLength);
    if (dv.getUint32(0x1c, false) === 0xc2339f3d) return { platform: "GameCube", geometry: "GCM/ISO", offset: 0x1c };
    if (dv.getUint32(0x18, false) === 0x5d1c9ea3) return { platform: "Wii", geometry: "Wii ISO", offset: 0x18 };
  }

  const candidates = [
    { offset: 0x8001, geometry: "2048-byte ISO9660" },
    { offset: 0x9319, geometry: "2352-byte Raw Mode 2 Form 1 CD-ROM (PS1/Saturn)" },
    { offset: 0x9311, geometry: "2352-byte Raw Mode 1 CD-ROM" },
  ];
  for (const c of candidates) {
    if (headBytes.length >= c.offset + 5 && readAscii(headBytes, c.offset, c.offset + 5) === "CD001") {
      const win = readAscii(headBytes, c.offset, Math.min(headBytes.length, c.offset + 2048));
      const platform = win.includes("PSP_GAME")
        ? "PSP UMD"
        : win.includes("PLAYSTATION")
        ? "PlayStation"
        : ascii0.includes("SEGA SEGASATURN")
        ? "Sega Saturn"
        : ascii0.includes("SEGA SEGAKATANA")
        ? "Sega Dreamcast"
        : "ISO9660 Optical Disc";
      return { platform, geometry: c.geometry, offset: c.offset };
    }
  }
  return null;
}

export function inspectPngHeader(bytes) {
  if (!bytes || bytes.length < 24) return null;
  if (bytes[0] !== 0x89 || bytes[1] !== 0x50 || bytes[2] !== 0x4e || bytes[3] !== 0x47) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { width: dv.getUint32(16, false), height: dv.getUint32(20, false) };
}

/**
 * Lossless byte-level CRLF -> LF normalizer.
 * Preserves Shift-JIS (CP932), Windows-1252, GBK, EUC-KR, UTF-8, and UTF-16LE/BE byte-for-byte
 * without ever performing a lossy UTF-8 decode/re-encode round-trip.
 */
export function normalizeCrlfBytes(bytes) {
  if (!bytes || bytes.length < 2) return { changed: false, bytes };

  // UTF-16LE BOM (FF FE)
  if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    let count = 0;
    for (let i = 2; i + 3 < bytes.length; i += 2) {
      if (bytes[i] === 0x0d && bytes[i + 1] === 0x00 && bytes[i + 2] === 0x0a && bytes[i + 3] === 0x00) {
        count++;
      }
    }
    if (count === 0) return { changed: false, bytes };
    const out = new Uint8Array(bytes.length - count * 2);
    let w = 0;
    out[w++] = bytes[0];
    out[w++] = bytes[1];
    for (let i = 2; i < bytes.length; i += 2) {
      if (
        i + 3 < bytes.length &&
        bytes[i] === 0x0d &&
        bytes[i + 1] === 0x00 &&
        bytes[i + 2] === 0x0a &&
        bytes[i + 3] === 0x00
      ) {
        continue;
      }
      out[w++] = bytes[i];
      if (i + 1 < bytes.length) out[w++] = bytes[i + 1];
    }
    return { changed: true, bytes: out };
  }

  // UTF-16BE BOM (FE FF)
  if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    let count = 0;
    for (let i = 2; i + 3 < bytes.length; i += 2) {
      if (bytes[i] === 0x00 && bytes[i + 1] === 0x0d && bytes[i + 2] === 0x00 && bytes[i + 3] === 0x0a) {
        count++;
      }
    }
    if (count === 0) return { changed: false, bytes };
    const out = new Uint8Array(bytes.length - count * 2);
    let w = 0;
    out[w++] = bytes[0];
    out[w++] = bytes[1];
    for (let i = 2; i < bytes.length; i += 2) {
      if (
        i + 3 < bytes.length &&
        bytes[i] === 0x00 &&
        bytes[i + 1] === 0x0d &&
        bytes[i + 2] === 0x00 &&
        bytes[i + 3] === 0x0a
      ) {
        continue;
      }
      out[w++] = bytes[i];
      if (i + 1 < bytes.length) out[w++] = bytes[i + 1];
    }
    return { changed: true, bytes: out };
  }

  // Guard: skip binary files containing NUL bytes
  const scanLen = Math.min(bytes.length, 4096);
  for (let i = 0; i < scanLen; i++) {
    if (bytes[i] === 0x00) return { changed: false, bytes };
  }

  // Single-byte / ASCII-superset multi-byte (UTF-8, Shift-JIS, CP1252, GBK, EUC-KR):
  // 0x0D and 0x0A are never valid trail bytes in Shift-JIS/GBK/EUC-KR/UTF-8, so stripping 0x0D before 0x0A is 100% lossless!
  let crlfCount = 0;
  for (let i = 0; i + 1 < bytes.length; i++) {
    if (bytes[i] === 0x0d && bytes[i + 1] === 0x0a) crlfCount++;
  }
  if (crlfCount === 0) return { changed: false, bytes };

  const out = new Uint8Array(bytes.length - crlfCount);
  let w = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0x0d && i + 1 < bytes.length && bytes[i + 1] === 0x0a) continue;
    out[w++] = bytes[i];
  }
  return { changed: true, bytes: out };
}

/**
 * Clean-room IPS binary patcher (`PATCH` ... `EOF`).
 */
export function applyIpsPatch(sourceBytes, patchBytes) {
  if (!patchBytes || patchBytes.length < 8 || readAscii(patchBytes, 0, 5) !== "PATCH") {
    throw new Error("Invalid IPS patch header (expected 'PATCH')");
  }
  let maxLen = sourceBytes.length;
  const ops = [];
  let p = 5;

  while (p + 3 <= patchBytes.length) {
    if (patchBytes[p] === 0x45 && patchBytes[p + 1] === 0x4f && patchBytes[p + 2] === 0x46) {
      p += 3;
      break;
    }
    const offset = (patchBytes[p] << 16) | (patchBytes[p + 1] << 8) | patchBytes[p + 2];
    p += 3;
    if (p + 2 > patchBytes.length) throw new Error("Truncated IPS record size");
    const size = (patchBytes[p] << 8) | patchBytes[p + 1];
    p += 2;
    if (size === 0) {
      if (p + 3 > patchBytes.length) throw new Error("Truncated IPS RLE record");
      const rleSize = (patchBytes[p] << 8) | patchBytes[p + 1];
      const val = patchBytes[p + 2];
      p += 3;
      ops.push({ offset, rleSize, val });
      if (offset + rleSize > maxLen) maxLen = offset + rleSize;
    } else {
      if (p + size > patchBytes.length) throw new Error("Truncated IPS data payload");
      ops.push({ offset, data: patchBytes.subarray(p, p + size) });
      p += size;
      if (offset + size > maxLen) maxLen = offset + size;
    }
  }

  let truncLen = null;
  if (p + 3 === patchBytes.length) {
    truncLen = (patchBytes[p] << 16) | (patchBytes[p + 1] << 8) | patchBytes[p + 2];
  }

  const out = new Uint8Array(truncLen !== null ? truncLen : maxLen);
  out.set(sourceBytes.subarray(0, Math.min(sourceBytes.length, out.length)), 0);
  for (const op of ops) {
    if (op.data) {
      out.set(op.data.subarray(0, Math.max(0, Math.min(op.data.length, out.length - op.offset))), op.offset);
    } else {
      const end = Math.min(out.length, op.offset + op.rleSize);
      out.fill(op.val, op.offset, end);
    }
  }
  return out;
}

/**
 * Clean-room BPS binary patcher (`BPS1`) with full source/target/patch CRC32 verification.
 */
export function applyBpsPatch(sourceBytes, patchBytes) {
  if (!patchBytes || patchBytes.length < 19 || readAscii(patchBytes, 0, 4) !== "BPS1") {
    throw new Error("Invalid BPS patch header (expected 'BPS1')");
  }
  const dv = new DataView(patchBytes.buffer, patchBytes.byteOffset, patchBytes.byteLength);
  const patchEnd = patchBytes.length - 12;
  const expectedSrcCrc = dv.getUint32(patchEnd, true);
  const expectedTgtCrc = dv.getUint32(patchEnd + 4, true);
  const expectedPatchCrc = dv.getUint32(patchEnd + 8, true);

  const actualPatchCrc = crc32(patchBytes.subarray(0, patchEnd + 8));
  if (actualPatchCrc !== expectedPatchCrc) {
    throw new Error(`BPS patch file corrupted (CRC32 mismatch: got 0x${actualPatchCrc.toString(16)}, expected 0x${expectedPatchCrc.toString(16)})`);
  }
  const actualSrcCrc = crc32(sourceBytes);
  if (actualSrcCrc !== expectedSrcCrc) {
    throw new Error(`Source ROM does not match BPS patch (source CRC32 0x${actualSrcCrc.toString(16)} != expected 0x${expectedSrcCrc.toString(16)})`);
  }

  let pos = 4;
  const readVarInt = () => {
    let data = 0;
    let shift = 1;
    while (pos < patchEnd) {
      const x = patchBytes[pos++];
      data += (x & 0x7f) * shift;
      if (x & 0x80) break;
      shift <<= 7;
      data += shift;
    }
    return data;
  };

  const srcSize = readVarInt();
  if (srcSize !== sourceBytes.length) {
    throw new Error(`Source size mismatch for BPS patch (${sourceBytes.length} != expected ${srcSize})`);
  }
  const tgtSize = readVarInt();
  const metaSize = readVarInt();
  pos += metaSize;

  const target = new Uint8Array(tgtSize);
  let outOff = 0;
  let srcRelOff = 0;
  let tgtRelOff = 0;

  while (pos < patchEnd) {
    const cmd = readVarInt();
    const action = cmd & 3;
    const len = (cmd >> 2) + 1;
    if (action === 0) {
      // SourceRead
      for (let i = 0; i < len; i++) {
        target[outOff] = sourceBytes[outOff];
        outOff++;
      }
    } else if (action === 1) {
      // TargetRead
      for (let i = 0; i < len; i++) {
        target[outOff++] = patchBytes[pos++];
      }
    } else if (action === 2) {
      // SourceCopy
      const d = readVarInt();
      srcRelOff += (d & 1 ? -1 : 1) * (d >> 1);
      for (let i = 0; i < len; i++) {
        target[outOff++] = sourceBytes[srcRelOff++];
      }
    } else {
      // TargetCopy
      const d = readVarInt();
      tgtRelOff += (d & 1 ? -1 : 1) * (d >> 1);
      for (let i = 0; i < len; i++) {
        target[outOff++] = target[tgtRelOff++];
      }
    }
  }

  const actualTgtCrc = crc32(target);
  if (actualTgtCrc !== expectedTgtCrc) {
    throw new Error(`BPS output verification failed (CRC32 0x${actualTgtCrc.toString(16)} != expected 0x${expectedTgtCrc.toString(16)})`);
  }
  return target;
}
