/**
 * portify-pack Zero-Dependency Browser & Node Preflight Binary Probes (v1.0.0)
 *
 * Operates purely on Uint8Array slices (zero Node fs dependency) so the exact same
 * preflight checks run in Chrome Android, Desktop browsers, and Node CI tests.
 */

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
    let name = readAscii(bytes, off, off + 8).replace(/\0.*$/, "").trim().toLowerCase();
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
    encrypted: (packFlags & 1) !== 0,
  };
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
    return { converted: true, format: "v64", bytes: out };
  }
  // n64 little-endian 32-bit word swap
  for (let i = 0; i + 3 < bytes.length; i += 4) {
    out[i] = bytes[i + 3];
    out[i + 1] = bytes[i + 2];
    out[i + 2] = bytes[i + 1];
    out[i + 3] = bytes[i];
  }
  return { converted: true, format: "n64", bytes: out };
}

export function inspectPngHeader(bytes) {
  if (!bytes || bytes.length < 24) return null;
  if (bytes[0] !== 0x89 || bytes[1] !== 0x50 || bytes[2] !== 0x4e || bytes[3] !== 0x47) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { width: dv.getUint32(16, false), height: dv.getUint32(20, false) };
}
