import { deflateRawSync, inflateRawSync } from "node:zlib";
import type { BufferPassResult, DexStats } from "../../core/types.js";
import { dropDexSidecarStrings, recomputeDexChecksums } from "./dex-sidecar.js";

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = (CRC32_TABLE[(crc ^ (buf[i] ?? 0)) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Unbla Android DEX buffer.
 */
export function unblaDex(buffer: Buffer): BufferPassResult<DexStats & Record<string, unknown>> {
  if (buffer.length < 0x70 || buffer.subarray(0, 4).toString("latin1") !== "dex\n") {
    throw new Error("Invalid Android DEX header");
  }
  const latin1 = buffer.toString("latin1");
  const isDecoyMultidex =
    latin1.includes("BLA-DEX-XREF-V1") ||
    latin1.includes("Lcom/enclave/xref/") ||
    latin1.includes("Lcom/bla/decoy/");

  const marker = Buffer.from("\0[BLA-DEX-SHIELD-V1]", "utf8");
  const idx = buffer.indexOf(marker, 0x70);
  let cur = idx === -1 ? Buffer.from(buffer) : recomputeDexChecksums(buffer.subarray(0, idx));
  const trailerStrippedBytes = idx === -1 ? 0 : buffer.length - cur.length;

  let sidecarStringsStripped = 0;
  if (cur.includes(Buffer.from("bla.sidecar.v1=", "utf8"))) {
    const res = dropDexSidecarStrings(cur);
    if (res && res.strippedStrings > 0) {
      cur = Buffer.from(res.buffer);
      sidecarStringsStripped = res.strippedStrings;
    }
  }

  return {
    buffer: cur,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: cur.length,
      trailerStrippedBytes,
      sidecarStringsStripped,
      ...(isDecoyMultidex ? { isDecoyMultidex: true as const } : {}),
    },
  };
}

/**
 * Unbla Unity IL2CPP `global-metadata.dat` (`0xFAB11BAF`).
 */
export function unblaIl2cppMetadata(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly trailerStrippedBytes: number;
}> {
  if (buffer.length < 256 || buffer.readUInt32LE(0) !== 0xfab11baf) {
    throw new Error("Invalid Unity IL2CPP global-metadata.dat header");
  }
  const marker = Buffer.from("\0[BLA-IL2CPP-SHIELD]\0", "utf8");
  const idx = buffer.indexOf(marker, 256);
  if (idx === -1) {
    return {
      buffer: Buffer.from(buffer),
      stats: { bytesBefore: buffer.length, bytesAfter: buffer.length, trailerStrippedBytes: 0 },
    };
  }
  const recovered = Buffer.from(buffer.subarray(0, idx));
  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      trailerStrippedBytes: buffer.length - recovered.length,
    },
  };
}

const BLA_PLIST_KEY_RE =
  /^BLA(?:EnclaveAttestationAuthority|EnclaveVsockDelegationCID|CanaryCredential_\d+|TransportEndpoint_\d+|SystemDiagnostic_\d+)(?:_\d+)*$/;

function isBinaryPlistMagic(buf: Buffer): boolean {
  if (buf.length < 8) return false;
  const tag = buf.subarray(0, 8).toString("ascii");
  return tag === "bplist00" || tag === "bplist01";
}

function readPlistUInt(bytes: Buffer, offset: number, width: number): number {
  let value = 0;
  for (const b of bytes.subarray(offset, offset + width)) value = value * 256 + b;
  return value;
}

function plistUIntWidth(value: number): 1 | 2 | 4 | 8 {
  if (value <= 0xff) return 1;
  if (value <= 0xffff) return 2;
  return value <= 0xffffffff ? 4 : 8;
}

function writePlistUInt(bytes: Buffer, value: number, offset: number, width: 1 | 2 | 4 | 8): void {
  if (width === 8) bytes.writeBigUInt64BE(BigInt(value), offset);
  else bytes.writeUIntBE(value, offset, width);
}

function readPlistObjSize(obj: Buffer): { readonly count: number; readonly dataStart: number } {
  const b0 = obj[0] ?? 0;
  const b1 = obj[1] ?? 0;
  const count = b0 & 15;
  if (count < 15) return { count, dataStart: 1 };
  const width = 2 ** (b1 & 15);
  return { count: readPlistUInt(obj, 2, width), dataStart: 2 + width };
}

function readBplistRefs(obj: Buffer, width: number, isDict: boolean): number[] {
  const { count, dataStart } = readPlistObjSize(obj);
  const total = count * (isDict ? 2 : 1);
  return Array.from({ length: total }, (_, i) => readPlistUInt(obj, dataStart + i * width, width));
}

function encodeBplistCollection(type: number, refs: readonly number[], width: 1 | 2 | 4 | 8): Buffer {
  const data = Buffer.alloc(refs.length * width);
  refs.forEach((r, i) => writePlistUInt(data, r, i * width, width));
  const count = type === 0xd0 ? refs.length / 2 : refs.length;
  if (count < 15) return Buffer.concat([Buffer.from([type | count]), data]);
  const cWidth = plistUIntWidth(count);
  const cHdr = Buffer.alloc(2 + cWidth);
  cHdr[0] = type | 15;
  cHdr[1] = 0x10 | Math.log2(cWidth);
  writePlistUInt(cHdr, count, 2, cWidth);
  return Buffer.concat([cHdr, data]);
}

function readBplistString(obj: Buffer): string | null {
  const b0 = obj[0] ?? 0;
  const type = b0 & 0xf0;
  const { count, dataStart } = readPlistObjSize(obj);
  if (type === 0x50 || type === 0x70) return obj.subarray(dataStart, dataStart + count).toString("utf8");
  if (type === 0x60) return Buffer.from(obj.subarray(dataStart, dataStart + count * 2)).swap16().toString("utf16le");
  return null;
}

function unblaBinaryPlist(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly removedKeys: number;
}> & { readonly format: string } {
  const bplistMagic = Buffer.from(buffer.subarray(0, 8));
  const trailerStart = buffer.length - 32;
  const trailer = buffer.subarray(trailerStart);
  const offsetWidth = trailer[6] ?? 1;
  const refWidth = (trailer[7] ?? 1) as 1 | 2 | 4 | 8;
  const count = readPlistUInt(trailer, 8, 8);
  const rootId = readPlistUInt(trailer, 16, 8);
  const offsetsStart = readPlistUInt(trailer, 24, 8);

  const offsets = Array.from({ length: count }, (_, i) => readPlistUInt(buffer, offsetsStart + i * offsetWidth, offsetWidth));
  const sorted = [...offsets].sort((a, b) => a - b);
  const ends = new Map<number, number>();
  sorted.forEach((off, i) => ends.set(off, sorted[i + 1] ?? offsetsStart));
  const objects: Buffer[] = offsets.map((off) => Buffer.from(buffer.subarray(off, ends.get(off) ?? offsetsStart)));

  const root = objects[rootId];
  let removedKeys = 0;
  if (root && ((root[0] ?? 0) & 0xf0) === 0xd0) {
    const refs = readBplistRefs(root, refWidth, true);
    const half = refs.length / 2;
    const keptK: number[] = [];
    const keptV: number[] = [];
    for (let i = 0; i < half; i += 1) {
      const kRef = refs[i];
      const vRef = refs[half + i];
      if (kRef === undefined || vRef === undefined) continue;
      const kObj = objects[kRef];
      const kStr = kObj ? readBplistString(kObj) : null;
      if (kStr && BLA_PLIST_KEY_RE.test(kStr)) {
        removedKeys += 1;
      } else {
        keptK.push(kRef);
        keptV.push(vRef);
      }
    }
    objects[rootId] = encodeBplistCollection(0xd0, [...keptK, ...keptV], refWidth);
  }

  const oldToNew = new Map<number, number>();
  const queue: number[] = [rootId];
  oldToNew.set(rootId, 0);
  const orderedOldIds: number[] = [];
  while (queue.length > 0) {
    const cur = queue.shift();
    if (cur === undefined) break;
    orderedOldIds.push(cur);
    const obj = objects[cur];
    if (!obj) continue;
    const tp = (obj[0] ?? 0) & 0xf0;
    if (tp === 0xa0 || tp === 0xc0 || tp === 0xd0) {
      const childRefs = readBplistRefs(obj, refWidth, tp === 0xd0);
      for (const r of childRefs) {
        if (!oldToNew.has(r)) {
          oldToNew.set(r, oldToNew.size);
          queue.push(r);
        }
      }
    }
  }

  const newRefWidth = plistUIntWidth(orderedOldIds.length);
  const newObjects = orderedOldIds.map((oldId) => {
    const obj = objects[oldId] ?? Buffer.alloc(0);
    const tp = (obj[0] ?? 0) & 0xf0;
    if (tp === 0xa0 || tp === 0xc0 || tp === 0xd0) {
      const mappedRefs = readBplistRefs(obj, refWidth, tp === 0xd0).map((r) => oldToNew.get(r) ?? 0);
      return encodeBplistCollection(tp, mappedRefs, newRefWidth);
    }
    return obj;
  });

  let cursor = bplistMagic.length;
  const newOffsets = newObjects.map((o) => {
    const off = cursor;
    cursor += o.length;
    return off;
  });
  const newOffsetWidth = plistUIntWidth(cursor);
  const table = Buffer.alloc(newOffsets.length * newOffsetWidth);
  newOffsets.forEach((o, i) => writePlistUInt(table, o, i * newOffsetWidth, newOffsetWidth));
  const outTrailer = Buffer.alloc(32, 0);
  outTrailer[6] = newOffsetWidth;
  outTrailer[7] = newRefWidth;
  outTrailer.writeBigUInt64BE(BigInt(newObjects.length), 8);
  outTrailer.writeBigUInt64BE(0n, 16);
  outTrailer.writeBigUInt64BE(BigInt(cursor), 24);

  const recovered = Buffer.concat([bplistMagic, ...newObjects, table, outTrailer]);
  return {
    format: "apple-bplist",
    buffer: recovered,
    stats: { bytesBefore: buffer.length, bytesAfter: recovered.length, removedKeys },
  };
}

/**
 * Unbla Apple XML or Binary Property List.
 */
export function unblaApplePlist(rawBuffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly removedKeys: number;
}> & { readonly format: string } {
  if (isBinaryPlistMagic(rawBuffer)) {
    return unblaBinaryPlist(rawBuffer);
  }
  const utf16BE = (rawBuffer[0] === 0xfe && rawBuffer[1] === 0xff) || (rawBuffer[0] === 0 && rawBuffer[1] === 0x3c);
  const utf16LE = (rawBuffer[0] === 0xff && rawBuffer[1] === 0xfe) || (rawBuffer[0] === 0x3c && rawBuffer[1] === 0);
  const encoding: BufferEncoding = utf16BE || utf16LE ? "utf16le" : "utf8";
  const xmlIn = (utf16BE ? Buffer.from(rawBuffer).swap16() : rawBuffer).toString(encoding).replace(/^\uFEFF/, "");

  let removedKeys = 0;
  const keyValRe =
    /[ \t]*<key>(BLA(?:EnclaveAttestationAuthority|EnclaveVsockDelegationCID|CanaryCredential_\d+|TransportEndpoint_\d+|SystemDiagnostic_\d+)(?:_\d+)*)<\/key>\s*<(string|integer)>[\s\S]*?<\/\2>\r?\n?/g;
  const cleanedXml = xmlIn.replace(keyValRe, () => {
    removedKeys += 1;
    return "";
  });

  const outEnc = Buffer.from(encoding === "utf16le" ? `\uFEFF${cleanedXml}` : cleanedXml, encoding);
  const recovered = utf16BE ? outEnc.swap16() : outEnc;
  return {
    format: "apple-xml-plist",
    buffer: recovered,
    stats: { bytesBefore: rawBuffer.length, bytesAfter: recovered.length, removedKeys },
  };
}

interface ZipMemberEntry {
  readonly name: string;
  readonly data: Buffer;
  readonly method: number;
}

function readZip(bytes: Buffer): ZipMemberEntry[] {
  const end = bytes.length - 22;
  if (end < 0 || bytes.readUInt32LE(end) !== 0x06054b50) {
    throw new Error("Unsupported ZIP: missing standard 22-byte EOCD");
  }
  const count = bytes.readUInt16LE(end + 10);
  const cdStart = bytes.readUInt32LE(end + 16);
  const entries: ZipMemberEntry[] = [];
  let c = cdStart;
  for (let i = 0; i < count; i += 1) {
    if (bytes.readUInt32LE(c) !== 0x02014b50) throw new Error("Truncated ZIP central directory");
    const method = bytes.readUInt16LE(c + 10);
    const compressedSize = bytes.readUInt32LE(c + 20);
    const nameLen = bytes.readUInt16LE(c + 28);
    const extraLen = bytes.readUInt16LE(c + 30);
    const commentLen = bytes.readUInt16LE(c + 32);
    const localOff = bytes.readUInt32LE(c + 42);
    const name = bytes.subarray(c + 46, c + 46 + nameLen).toString("utf8");
    const lNameLen = bytes.readUInt16LE(localOff + 26);
    const lExtraLen = bytes.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const rawComp = bytes.subarray(dataStart, dataStart + compressedSize);
    const data = method === 8 ? inflateRawSync(rawComp) : Buffer.from(rawComp);
    entries.push({ name, data, method });
    c += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function writeZip(files: readonly ZipMemberEntry[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const f of files) {
    const nameBuf = Buffer.from(f.name, "utf8");
    const useDeflate = f.method === 8 || f.data.length > 64;
    const payload = useDeflate ? deflateRawSync(f.data) : f.data;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(f.data);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(payload.length, 18);
    lh.writeUInt32LE(f.data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lh, nameBuf, payload);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(payload.length, 20);
    ch.writeUInt32LE(f.data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, nameBuf);

    offset += 30 + nameBuf.length + payload.length;
  }

  const cdSize = centrals.reduce((a, b) => a + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...locals, ...centrals, eocd]);
}

function isBlaDecoyZipMember(name: string, data: Buffer): boolean {
  if (/^(?:assets\/bla-shield|assets\/enclave|enclave)\//i.test(name)) return true;
  if (name === "lib/arm64-v8a/libbla_enclave_jni.so") return true;
  if (/^classes\d*\.dex$/i.test(name)) {
    const latin1 = data.toString("latin1");
    if (
      latin1.includes("Lcom/enclave/xref/") ||
      latin1.includes("Lcom/bla/decoy/") ||
      (/Lcom\/enclave\//.test(latin1) && !latin1.includes("[BLA-DEX-SHIELD-V1]"))
    ) {
      return true;
    }
  }
  return false;
}

export interface ZipApkCleanupItem {
  readonly name: string;
  readonly strippedBytes?: number;
  readonly sidecarStringsStripped?: number;
  readonly removedKeys?: number;
}

/**
 * Unbla ZIP / Android APK archive.
 */
export function unblaZipOrApk(
  buffer: Buffer,
  isApk = false
): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly entriesBefore: number;
  readonly entriesAfter: number;
  readonly pruned: string[];
  readonly memberCleanups: ZipApkCleanupItem[];
}> & { readonly format: "android-apk" | "archive-zip" } {
  const entries = readZip(buffer);
  const kept: ZipMemberEntry[] = [];
  const pruned: string[] = [];
  const memberCleanups: ZipApkCleanupItem[] = [];

  for (const ent of entries) {
    if (isBlaDecoyZipMember(ent.name, ent.data)) {
      pruned.push(ent.name);
      continue;
    }
    if (ent.name.endsWith(".dex") && ent.data.subarray(0, 4).toString("latin1") === "dex\n") {
      const cleaned = unblaDex(ent.data);
      if (cleaned.stats.trailerStrippedBytes > 0 || cleaned.stats.sidecarStringsStripped > 0) {
        memberCleanups.push({
          name: ent.name,
          strippedBytes: cleaned.stats.trailerStrippedBytes,
          ...(cleaned.stats.sidecarStringsStripped > 0
            ? { sidecarStringsStripped: cleaned.stats.sidecarStringsStripped }
            : {}),
        });
      }
      kept.push({ name: ent.name, data: cleaned.buffer, method: ent.method });
      continue;
    }
    if (ent.name.endsWith("global-metadata.dat") && ent.data.length >= 4 && ent.data.readUInt32LE(0) === 0xfab11baf) {
      const cleaned = unblaIl2cppMetadata(ent.data);
      if (cleaned.stats.trailerStrippedBytes > 0) {
        memberCleanups.push({ name: ent.name, strippedBytes: cleaned.stats.trailerStrippedBytes });
      }
      kept.push({ name: ent.name, data: cleaned.buffer, method: ent.method });
      continue;
    }
    if (ent.name.endsWith(".plist")) {
      const cleaned = unblaApplePlist(ent.data);
      if (cleaned.stats.removedKeys > 0) {
        memberCleanups.push({ name: ent.name, removedKeys: cleaned.stats.removedKeys });
      }
      kept.push({ name: ent.name, data: cleaned.buffer, method: ent.method });
      continue;
    }
    kept.push(ent);
  }

  const outBuf = writeZip(kept);
  return {
    format: isApk ? "android-apk" : "archive-zip",
    buffer: outBuf,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: outBuf.length,
      entriesBefore: entries.length,
      entriesAfter: kept.length,
      pruned,
      memberCleanups,
    },
  };
}
