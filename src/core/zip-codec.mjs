/**
 * portify-pack Zero-Dependency Universal ZIP / ZIP64 Reader & Writer (v1.0.0)
 *
 * Works natively in both Chrome Android / Modern Browsers (DecompressionStream)
 * and Node 20+ (node:zlib), with zero external npm/CDN dependencies.
 * Enforces Zip-slip rejection and Windows backslash (`\`) normalization.
 */

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const utf8Dec = new TextDecoder("utf-8");
const utf8Enc = new TextEncoder();

async function inflateRaw(compressed) {
  if (typeof DecompressionStream !== "undefined") {
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    const writePromise = writer.write(compressed).then(() => writer.close());
    const chunks = [];
    const reader = ds.readable.getReader();
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
    await writePromise;
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
  // Fallback for Node environments without global DecompressionStream
  const { inflateRawSync } = await import("node:zlib");
  return new Uint8Array(inflateRawSync(compressed));
}

export function sanitizeArchivePath(rawName) {
  const norm = String(rawName || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!norm || norm.endsWith("/")) return null;
  const segs = norm.split("/").filter((s) => s.length > 0 && s !== ".");
  if (segs.length === 0 || segs.some((s) => s === "..")) {
    throw new Error(`Unsafe zip-slip path rejected: ${rawName}`);
  }
  return segs.join("/");
}

/**
 * Extract all file entries from a ZIP / ZIP64 Uint8Array into [{ path, bytes }].
 */
export async function readZipEntries(zipBytes, onProgress = null) {
  const u8 = zipBytes instanceof Uint8Array ? zipBytes : new Uint8Array(zipBytes);
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  if (u8.length < 22) throw new Error("File is too small to be a valid ZIP archive");

  const searchStart = Math.max(0, u8.length - 65557);
  let eocd = -1;
  for (let i = u8.length - 22; i >= searchStart; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) throw new Error("ZIP End-of-Central-Directory signature not found");

  let totalEntries = dv.getUint16(eocd + 10, true);
  let cdSize = dv.getUint32(eocd + 12, true);
  let cdOffset = dv.getUint32(eocd + 16, true);

  // ZIP64 EOCD Locator check
  if (eocd >= 20 && dv.getUint32(eocd - 20, true) === 0x07064b50) {
    const z64Off = Number(dv.getBigUint64(eocd - 12, true));
    if (z64Off >= 0 && z64Off + 56 <= u8.length && dv.getUint32(z64Off, true) === 0x06064b50) {
      totalEntries = Number(dv.getBigUint64(z64Off + 32, true));
      cdSize = Number(dv.getBigUint64(z64Off + 40, true));
      cdOffset = Number(dv.getBigUint64(z64Off + 48, true));
    }
  }

  const out = [];
  let pos = cdOffset;
  const cdEnd = Math.min(u8.length, cdOffset + cdSize);

  for (let i = 0; i < totalEntries && pos + 46 <= cdEnd; i++) {
    if (dv.getUint32(pos, true) !== 0x02014b50) break;
    const method = dv.getUint16(pos + 10, true);
    let compSize = dv.getUint32(pos + 20, true);
    let uncompSize = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    let lhOff = dv.getUint32(pos + 42, true);

    const rawName = utf8Dec.decode(u8.subarray(pos + 46, pos + 46 + nameLen));
    const extraEnd = pos + 46 + nameLen + extraLen;

    if ((uncompSize === 0xffffffff || compSize === 0xffffffff || lhOff === 0xffffffff) && extraEnd <= cdEnd) {
      let ep = pos + 46 + nameLen;
      while (ep + 4 <= extraEnd) {
        const hid = dv.getUint16(ep, true);
        const dsz = dv.getUint16(ep + 2, true);
        if (hid === 0x0001 && ep + 4 + dsz <= extraEnd) {
          let zp = ep + 4;
          if (uncompSize === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            uncompSize = Number(dv.getBigUint64(zp, true));
            zp += 8;
          }
          if (compSize === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            compSize = Number(dv.getBigUint64(zp, true));
            zp += 8;
          }
          if (lhOff === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            lhOff = Number(dv.getBigUint64(zp, true));
            zp += 8;
          }
          break;
        }
        ep += 4 + dsz;
      }
    }

    pos += 46 + nameLen + extraLen + commentLen;
    if (rawName.endsWith("/")) continue;
    const safePath = sanitizeArchivePath(rawName);
    if (!safePath) continue;

    if (lhOff + 30 > u8.length || dv.getUint32(lhOff, true) !== 0x04034b50) {
      throw new Error(`Corrupt ZIP local header for '${safePath}'`);
    }
    const lhNameLen = dv.getUint16(lhOff + 26, true);
    const lhExtraLen = dv.getUint16(lhOff + 28, true);
    const dataStart = lhOff + 30 + lhNameLen + lhExtraLen;
    const slice = u8.subarray(dataStart, dataStart + compSize);

    let bytes;
    if (method === 0) {
      bytes = new Uint8Array(slice);
    } else if (method === 8) {
      bytes = await inflateRaw(slice);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for '${safePath}'`);
    }
    out.push({ path: safePath, bytes });
    if (onProgress && i % 25 === 0) onProgress(i + 1, totalEntries);
  }
  return out;
}

/**
 * Create a clean, UTF-8-flagged STORE ZIP archive from [{ path, bytes }].
 * Uses STORE (method 0) for instant mobile speed and Android mmap compatibility.
 */
export function createZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const cleanPath = sanitizeArchivePath(entry.path);
    if (!cleanPath) continue;
    const nameBytes = utf8Enc.encode(cleanPath);
    const data = entry.bytes instanceof Uint8Array ? entry.bytes : new Uint8Array(entry.bytes);
    const crc = crc32(data);

    // Local file header (30 bytes + name)
    const lh = new Uint8Array(30 + nameBytes.length);
    const ldv = new DataView(lh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, 20, true); // version needed
    ldv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    ldv.setUint16(8, 0, true); // STORE
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, data.length, true);
    ldv.setUint32(22, data.length, true);
    ldv.setUint16(26, nameBytes.length, true);
    lh.set(nameBytes, 30);

    localParts.push(lh, data);

    // Central directory header (46 bytes + name)
    const cd = new Uint8Array(46 + nameBytes.length);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, 20, true);
    cdv.setUint16(6, 20, true);
    cdv.setUint16(8, 0x0800, true); // UTF-8
    cdv.setUint16(10, 0, true); // STORE
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, data.length, true);
    cdv.setUint32(24, data.length, true);
    cdv.setUint16(28, nameBytes.length, true);
    cdv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);
    centralParts.push(cd);

    offset += lh.length + data.length;
  }

  const cdStart = offset;
  let cdSize = 0;
  for (const p of centralParts) cdSize += p.length;

  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, centralParts.length, true);
  edv.setUint16(10, centralParts.length, true);
  edv.setUint32(12, cdSize, true);
  edv.setUint32(16, cdStart, true);

  const totalSize = cdStart + cdSize + eocd.length;
  const result = new Uint8Array(totalSize);
  let cursor = 0;
  for (const p of localParts) {
    result.set(p, cursor);
    cursor += p.length;
  }
  for (const p of centralParts) {
    result.set(p, cursor);
    cursor += p.length;
  }
  result.set(eocd, cursor);
  return result;
}
