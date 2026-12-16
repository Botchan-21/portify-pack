/**
 * portify-pack Zero-Dependency Streaming ZIP / ZIP64 Reader & Writer (v2.0.0)
 *
 * Key v2.0.0 upgrades:
 * - Random-access Blob.slice() / Uint8Array Central Directory reader (never loads full multi-GB ZIPs into RAM)
 * - True ZIP64 Writer (auto-emits 0x0001 extra fields + ZIP64 EOCD/Locator for >=65,535 files or >=4 GiB)
 * - Streaming sink output (FileSystemWritableFileStream / OPFS / chunked BlobParts — zero monolithic ArrayBuffer OOM)
 * - Legacy filename encoding support when GP bit 11 (UTF-8) is unset (UTF-8 fatal check -> Shift-JIS/CP932 / CP1252)
 * - Rejects password-encrypted ZIPs (bit 0) cleanly and enforces strict Zip-slip & backslash sanitization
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

export function crc32Update(crc, bytes) {
  let c = crc >>> 0;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return c >>> 0;
}

export function crc32(bytes) {
  return (crc32Update(0xffffffff, bytes) ^ 0xffffffff) >>> 0;
}

const utf8Enc = new TextEncoder();
const utf8StrictDec = new TextDecoder("utf-8", { fatal: true });
const utf8LooseDec = new TextDecoder("utf-8");

function decodeFilename(nameBytes, flags, fallbackEncoding = "auto") {
  const isUtf8Flag = (flags & 0x0800) !== 0;
  if (isUtf8Flag || fallbackEncoding === "utf-8") {
    return utf8LooseDec.decode(nameBytes);
  }
  if (fallbackEncoding && fallbackEncoding !== "auto") {
    try {
      return new TextDecoder(fallbackEncoding).decode(nameBytes);
    } catch {
      return utf8LooseDec.decode(nameBytes);
    }
  }
  // Auto mode when GP bit 11 is unset: accept valid UTF-8, otherwise try Shift-JIS (CP932) then windows-1252
  try {
    return utf8StrictDec.decode(nameBytes);
  } catch {
    try {
      return new TextDecoder("shift-jis", { fatal: true }).decode(nameBytes);
    } catch {
      try {
        return new TextDecoder("windows-1252").decode(nameBytes);
      } catch {
        return utf8LooseDec.decode(nameBytes);
      }
    }
  }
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
    if (chunks.length === 1) return chunks[0];
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return out;
  }
  const { inflateRawSync } = await import("node:zlib");
  return new Uint8Array(inflateRawSync(compressed));
}

function makeSliceReader(source) {
  if (source instanceof Uint8Array) {
    return {
      size: source.byteLength,
      async read(start, end) {
        return source.subarray(Math.max(0, start), Math.min(source.byteLength, end));
      },
    };
  }
  if (source instanceof ArrayBuffer) {
    const u8 = new Uint8Array(source);
    return {
      size: u8.byteLength,
      async read(start, end) {
        return u8.subarray(Math.max(0, start), Math.min(u8.byteLength, end));
      },
    };
  }
  if (source && typeof source.slice === "function" && typeof source.size === "number") {
    return {
      size: source.size,
      async read(start, end) {
        const s = Math.max(0, start);
        const e = Math.min(source.size, end);
        return new Uint8Array(await source.slice(s, e).arrayBuffer());
      },
    };
  }
  throw new Error("Unsupported ZIP input source (expected Blob, File, Uint8Array, or ArrayBuffer)");
}

/**
 * Random-access ZIP / ZIP64 Central Directory reader.
 * Reads ONLY the tail 64 KB + Central Directory slice, exposing lazy per-entry `readBytes()` and `readHead(n)`.
 */
export async function openZipReader(source, opts = {}) {
  const reader = makeSliceReader(source);
  const fileSize = reader.size;
  if (fileSize < 22) throw new Error("File is too small to be a valid ZIP archive");

  const fallbackEncoding = opts.filenameEncoding || "auto";
  const tailLen = Math.min(fileSize, 65557 + 20);
  const tailStart = fileSize - tailLen;
  const tail = await reader.read(tailStart, fileSize);
  const tdv = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);

  let eocdRel = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tdv.getUint32(i, true) === 0x06054b50) {
      eocdRel = i;
      break;
    }
  }
  if (eocdRel === -1) throw new Error("ZIP End-of-Central-Directory signature not found");

  let totalEntries = tdv.getUint16(eocdRel + 10, true);
  let cdSize = tdv.getUint32(eocdRel + 12, true);
  let cdOffset = tdv.getUint32(eocdRel + 16, true);

  // Check ZIP64 EOCD Locator (20 bytes before EOCD)
  if (eocdRel >= 20 && tdv.getUint32(eocdRel - 20, true) === 0x07064b50) {
    const z64Off = Number(tdv.getBigUint64(eocdRel - 12, true));
    if (z64Off >= 0 && z64Off + 56 <= fileSize) {
      const z64 = await reader.read(z64Off, z64Off + 56);
      const zdv = new DataView(z64.buffer, z64.byteOffset, z64.byteLength);
      if (zdv.getUint32(0, true) === 0x06064b50) {
        totalEntries = Number(zdv.getBigUint64(32, true));
        cdSize = Number(zdv.getBigUint64(40, true));
        cdOffset = Number(zdv.getBigUint64(48, true));
      }
    }
  }

  if (cdOffset < 0 || cdOffset + cdSize > fileSize) {
    throw new Error(`Corrupt ZIP Central Directory bounds (offset=${cdOffset}, size=${cdSize}, file=${fileSize})`);
  }

  const cdBuf = await reader.read(cdOffset, cdOffset + cdSize);
  const cdv = new DataView(cdBuf.buffer, cdBuf.byteOffset, cdBuf.byteLength);
  const entries = [];
  let pos = 0;

  for (let i = 0; i < totalEntries && pos + 46 <= cdBuf.length; i++) {
    if (cdv.getUint32(pos, true) !== 0x02014b50) break;
    const flags = cdv.getUint16(pos + 8, true);
    const method = cdv.getUint16(pos + 10, true);
    let compSize = cdv.getUint32(pos + 20, true);
    let uncompSize = cdv.getUint32(pos + 24, true);
    const nameLen = cdv.getUint16(pos + 28, true);
    const extraLen = cdv.getUint16(pos + 30, true);
    const commentLen = cdv.getUint16(pos + 32, true);
    let lhOff = cdv.getUint32(pos + 42, true);

    const nameBytes = cdBuf.subarray(pos + 46, pos + 46 + nameLen);
    const rawName = decodeFilename(nameBytes, flags, fallbackEncoding);
    const extraEnd = pos + 46 + nameLen + extraLen;

    if ((uncompSize === 0xffffffff || compSize === 0xffffffff || lhOff === 0xffffffff) && extraEnd <= cdBuf.length) {
      let ep = pos + 46 + nameLen;
      while (ep + 4 <= extraEnd) {
        const hid = cdv.getUint16(ep, true);
        const dsz = cdv.getUint16(ep + 2, true);
        if (hid === 0x0001 && ep + 4 + dsz <= extraEnd) {
          let zp = ep + 4;
          if (uncompSize === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            uncompSize = Number(cdv.getBigUint64(zp, true));
            zp += 8;
          }
          if (compSize === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            compSize = Number(cdv.getBigUint64(zp, true));
            zp += 8;
          }
          if (lhOff === 0xffffffff && zp + 8 <= ep + 4 + dsz) {
            lhOff = Number(cdv.getBigUint64(zp, true));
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

    if ((flags & 0x0001) !== 0) {
      throw new Error(`Password-encrypted ZIP entry rejected: '${safePath}'. Extract with your password first.`);
    }

    const meta = { path: safePath, size: uncompSize, compSize, method, flags, lhOff };

    const resolveDataStart = async () => {
      if (meta.lhOff + 30 > fileSize) throw new Error(`Corrupt ZIP local header for '${safePath}'`);
      const lh = await reader.read(meta.lhOff, meta.lhOff + 30);
      const ldv = new DataView(lh.buffer, lh.byteOffset, lh.byteLength);
      if (ldv.getUint32(0, true) !== 0x04034b50) {
        throw new Error(`Corrupt ZIP local header signature for '${safePath}'`);
      }
      const lhNameLen = ldv.getUint16(26, true);
      const lhExtraLen = ldv.getUint16(28, true);
      return meta.lhOff + 30 + lhNameLen + lhExtraLen;
    };

    entries.push({
      path: safePath,
      size: uncompSize,
      method,
      async readHead(maxBytes = 65536) {
        const dataStart = await resolveDataStart();
        if (method === 0) {
          return await reader.read(dataStart, dataStart + Math.min(compSize, maxBytes));
        }
        const full = await this.readBytes();
        return full.subarray(0, Math.min(full.length, maxBytes));
      },
      async readBytes() {
        const dataStart = await resolveDataStart();
        if (dataStart + compSize > fileSize) {
          throw new Error(`Truncated ZIP entry payload for '${safePath}'`);
        }
        const slice = await reader.read(dataStart, dataStart + compSize);
        if (method === 0) {
          return new Uint8Array(slice);
        }
        if (method === 8) {
          return await inflateRaw(slice);
        }
        throw new Error(`Unsupported ZIP compression method ${method} for '${safePath}'`);
      },
    });
  }

  return { entries, totalEntries };
}

/**
 * Convenience eager reader returning [{ path, bytes }] (backed by random-access openZipReader).
 */
export async function readZipEntries(source, onProgress = null, opts = {}) {
  const { entries } = await openZipReader(source, opts);
  const out = [];
  for (let i = 0; i < entries.length; i++) {
    const bytes = await entries[i].readBytes();
    out.push({ path: entries[i].path, bytes });
    if (onProgress && i % 25 === 0) onProgress(i + 1, entries.length);
  }
  return out;
}

const U32_MAX = 0xffffffff;
const U16_MAX = 0xffff;

/**
 * Streaming ZIP / ZIP64 STORE Writer.
 * Emits chunks directly to `writeChunk(u8)` (e.g., OPFS / FileSystemWritableFileStream / BlobParts array),
 * automatically upgrading entries and EOCD to ZIP64 when count >= 65,535 or sizes/offsets >= 4 GiB.
 */
export class StreamingZipWriter {
  constructor(writeChunk, opts = {}) {
    this.writeChunk = writeChunk;
    this.forceZip64 = Boolean(opts.forceZip64);
    this.centralRecords = [];
    this.offset = 0n;
    this.entryCount = 0;
  }

  async addEntry(rawPath, bytes) {
    const cleanPath = sanitizeArchivePath(rawPath);
    if (!cleanPath) return;
    const nameBytes = utf8Enc.encode(cleanPath);
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const sizeBig = BigInt(data.byteLength);
    const crc = crc32(data);
    const lhOffset = this.offset;

    const needZip64Size = this.forceZip64 || sizeBig >= BigInt(U32_MAX);
    const needZip64Offset = this.forceZip64 || lhOffset >= BigInt(U32_MAX);
    const verNeeded = needZip64Size || needZip64Offset ? 45 : 20;

    // Local Header (+ optional 20-byte ZIP64 extra field)
    const lhExtraLen = needZip64Size ? 20 : 0;
    const lh = new Uint8Array(30 + nameBytes.length + lhExtraLen);
    const ldv = new DataView(lh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, verNeeded, true);
    ldv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    ldv.setUint16(8, 0, true); // STORE
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, needZip64Size ? U32_MAX : data.byteLength, true);
    ldv.setUint32(22, needZip64Size ? U32_MAX : data.byteLength, true);
    ldv.setUint16(26, nameBytes.length, true);
    ldv.setUint16(28, lhExtraLen, true);
    lh.set(nameBytes, 30);
    if (needZip64Size) {
      const eo = 30 + nameBytes.length;
      ldv.setUint16(eo, 0x0001, true);
      ldv.setUint16(eo + 2, 16, true);
      ldv.setBigUint64(eo + 4, sizeBig, true);
      ldv.setBigUint64(eo + 12, sizeBig, true);
    }

    await this.writeChunk(lh);
    if (data.byteLength > 0) {
      await this.writeChunk(data);
    }
    this.offset += BigInt(lh.byteLength) + sizeBig;

    // Central Directory record (+ optional ZIP64 extra field)
    const cdZip64Fields = (needZip64Size ? 16 : 0) + (needZip64Offset ? 8 : 0);
    const cdExtraLen = cdZip64Fields > 0 ? 4 + cdZip64Fields : 0;
    const cd = new Uint8Array(46 + nameBytes.length + cdExtraLen);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, verNeeded, true);
    cdv.setUint16(6, verNeeded, true);
    cdv.setUint16(8, 0x0800, true);
    cdv.setUint16(10, 0, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, needZip64Size ? U32_MAX : data.byteLength, true);
    cdv.setUint32(24, needZip64Size ? U32_MAX : data.byteLength, true);
    cdv.setUint16(28, nameBytes.length, true);
    cdv.setUint16(30, cdExtraLen, true);
    cdv.setUint32(42, needZip64Offset ? U32_MAX : Number(lhOffset), true);
    cd.set(nameBytes, 46);
    if (cdExtraLen > 0) {
      let eo = 46 + nameBytes.length;
      cdv.setUint16(eo, 0x0001, true);
      cdv.setUint16(eo + 2, cdZip64Fields, true);
      eo += 4;
      if (needZip64Size) {
        cdv.setBigUint64(eo, sizeBig, true);
        cdv.setBigUint64(eo + 8, sizeBig, true);
        eo += 16;
      }
      if (needZip64Offset) {
        cdv.setBigUint64(eo, lhOffset, true);
      }
    }

    this.centralRecords.push(cd);
    this.entryCount++;
  }

  async finalize() {
    const cdStart = this.offset;
    let cdSize = 0n;
    for (const rec of this.centralRecords) {
      await this.writeChunk(rec);
      cdSize += BigInt(rec.byteLength);
    }
    const cdEnd = cdStart + cdSize;
    const countBig = BigInt(this.entryCount);
    const needZip64Eocd =
      this.forceZip64 ||
      this.entryCount >= U16_MAX ||
      cdSize >= BigInt(U32_MAX) ||
      cdStart >= BigInt(U32_MAX);

    if (needZip64Eocd) {
      // ZIP64 End of Central Directory Record (56 bytes)
      const z64 = new Uint8Array(56);
      const zdv = new DataView(z64.buffer);
      zdv.setUint32(0, 0x06064b50, true);
      zdv.setBigUint64(4, 44n, true);
      zdv.setUint16(12, 45, true);
      zdv.setUint16(14, 45, true);
      zdv.setUint32(16, 0, true);
      zdv.setUint32(20, 0, true);
      zdv.setBigUint64(24, countBig, true);
      zdv.setBigUint64(32, countBig, true);
      zdv.setBigUint64(40, cdSize, true);
      zdv.setBigUint64(48, cdStart, true);
      await this.writeChunk(z64);

      // ZIP64 End of Central Directory Locator (20 bytes)
      const loc = new Uint8Array(20);
      const ldv = new DataView(loc.buffer);
      ldv.setUint32(0, 0x07064b50, true);
      ldv.setUint32(4, 0, true);
      ldv.setBigUint64(8, cdEnd, true);
      ldv.setUint32(16, 1, true);
      await this.writeChunk(loc);
    }

    const eocd = new Uint8Array(22);
    const edv = new DataView(eocd.buffer);
    edv.setUint32(0, 0x06054b50, true);
    edv.setUint16(8, this.entryCount >= U16_MAX ? U16_MAX : this.entryCount, true);
    edv.setUint16(10, this.entryCount >= U16_MAX ? U16_MAX : this.entryCount, true);
    edv.setUint32(12, cdSize >= BigInt(U32_MAX) ? U32_MAX : Number(cdSize), true);
    edv.setUint32(16, cdStart >= BigInt(U32_MAX) ? U32_MAX : Number(cdStart), true);
    await this.writeChunk(eocd);

    this.offset = cdEnd + (needZip64Eocd ? 76n : 0n) + 22n;
    return { totalBytes: Number(this.offset), entryCount: this.entryCount, zip64: needZip64Eocd };
  }
}

/**
 * Synchronous-compatible helper for small/in-memory ZIP/ZIP64 creation (used in unit tests).
 */
export function createZip(entries, opts = {}) {
  const chunks = [];
  let totalSize = 0;
  const writer = new StreamingZipWriter((chunk) => {
    chunks.push(chunk);
    totalSize += chunk.byteLength;
  }, opts);

  // StreamingZipWriter only awaits writeChunk; with sync callback we can still invoke synchronously via a helper
  // but keep createZip clean and sync by duplicating the fast-path loop? Better: expose sync createZip + async createZipBlobParts!
  const centralRecords = [];
  let offset = 0n;
  const forceZip64 = Boolean(opts.forceZip64);

  for (const entry of entries) {
    const cleanPath = sanitizeArchivePath(entry.path);
    if (!cleanPath) continue;
    const nameBytes = utf8Enc.encode(cleanPath);
    const data = entry.bytes instanceof Uint8Array ? entry.bytes : new Uint8Array(entry.bytes);
    const sizeBig = BigInt(data.byteLength);
    const crc = crc32(data);
    const lhOffset = offset;
    const needZip64Size = forceZip64 || sizeBig >= BigInt(U32_MAX);
    const needZip64Offset = forceZip64 || lhOffset >= BigInt(U32_MAX);
    const verNeeded = needZip64Size || needZip64Offset ? 45 : 20;

    const lhExtraLen = needZip64Size ? 20 : 0;
    const lh = new Uint8Array(30 + nameBytes.length + lhExtraLen);
    const ldv = new DataView(lh.buffer);
    ldv.setUint32(0, 0x04034b50, true);
    ldv.setUint16(4, verNeeded, true);
    ldv.setUint16(6, 0x0800, true);
    ldv.setUint16(8, 0, true);
    ldv.setUint32(14, crc, true);
    ldv.setUint32(18, needZip64Size ? U32_MAX : data.byteLength, true);
    ldv.setUint32(22, needZip64Size ? U32_MAX : data.byteLength, true);
    ldv.setUint16(26, nameBytes.length, true);
    ldv.setUint16(28, lhExtraLen, true);
    lh.set(nameBytes, 30);
    if (needZip64Size) {
      const eo = 30 + nameBytes.length;
      ldv.setUint16(eo, 0x0001, true);
      ldv.setUint16(eo + 2, 16, true);
      ldv.setBigUint64(eo + 4, sizeBig, true);
      ldv.setBigUint64(eo + 12, sizeBig, true);
    }
    chunks.push(lh, data);
    totalSize += lh.byteLength + data.byteLength;
    offset += BigInt(lh.byteLength) + sizeBig;

    const cdZip64Fields = (needZip64Size ? 16 : 0) + (needZip64Offset ? 8 : 0);
    const cdExtraLen = cdZip64Fields > 0 ? 4 + cdZip64Fields : 0;
    const cd = new Uint8Array(46 + nameBytes.length + cdExtraLen);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, verNeeded, true);
    cdv.setUint16(6, verNeeded, true);
    cdv.setUint16(8, 0x0800, true);
    cdv.setUint16(10, 0, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, needZip64Size ? U32_MAX : data.byteLength, true);
    cdv.setUint32(24, needZip64Size ? U32_MAX : data.byteLength, true);
    cdv.setUint16(28, nameBytes.length, true);
    cdv.setUint16(30, cdExtraLen, true);
    cdv.setUint32(42, needZip64Offset ? U32_MAX : Number(lhOffset), true);
    cd.set(nameBytes, 46);
    if (cdExtraLen > 0) {
      let eo = 46 + nameBytes.length;
      cdv.setUint16(eo, 0x0001, true);
      cdv.setUint16(eo + 2, cdZip64Fields, true);
      eo += 4;
      if (needZip64Size) {
        cdv.setBigUint64(eo, sizeBig, true);
        cdv.setBigUint64(eo + 8, sizeBig, true);
        eo += 16;
      }
      if (needZip64Offset) {
        cdv.setBigUint64(eo, lhOffset, true);
      }
    }
    centralRecords.push(cd);
  }

  const cdStart = offset;
  let cdSize = 0n;
  for (const rec of centralRecords) {
    chunks.push(rec);
    totalSize += rec.byteLength;
    cdSize += BigInt(rec.byteLength);
  }
  const cdEnd = cdStart + cdSize;
  const entryCount = centralRecords.length;
  const countBig = BigInt(entryCount);
  const needZip64Eocd =
    forceZip64 || entryCount >= U16_MAX || cdSize >= BigInt(U32_MAX) || cdStart >= BigInt(U32_MAX);

  if (needZip64Eocd) {
    const z64 = new Uint8Array(56);
    const zdv = new DataView(z64.buffer);
    zdv.setUint32(0, 0x06064b50, true);
    zdv.setBigUint64(4, 44n, true);
    zdv.setUint16(12, 45, true);
    zdv.setUint16(14, 45, true);
    zdv.setBigUint64(24, countBig, true);
    zdv.setBigUint64(32, countBig, true);
    zdv.setBigUint64(40, cdSize, true);
    zdv.setBigUint64(48, cdStart, true);

    const loc = new Uint8Array(20);
    const ldv = new DataView(loc.buffer);
    ldv.setUint32(0, 0x07064b50, true);
    ldv.setBigUint64(8, cdEnd, true);
    ldv.setUint32(16, 1, true);

    chunks.push(z64, loc);
    totalSize += 76;
  }

  const eocd = new Uint8Array(22);
  const edv = new DataView(eocd.buffer);
  edv.setUint32(0, 0x06054b50, true);
  edv.setUint16(8, entryCount >= U16_MAX ? U16_MAX : entryCount, true);
  edv.setUint16(10, entryCount >= U16_MAX ? U16_MAX : entryCount, true);
  edv.setUint32(12, cdSize >= BigInt(U32_MAX) ? U32_MAX : Number(cdSize), true);
  edv.setUint32(16, cdStart >= BigInt(U32_MAX) ? U32_MAX : Number(cdStart), true);
  chunks.push(eocd);
  totalSize += 22;

  void writer;
  const result = new Uint8Array(totalSize);
  let cursor = 0;
  for (const p of chunks) {
    result.set(p, cursor);
    cursor += p.byteLength;
  }
  return result;
}
