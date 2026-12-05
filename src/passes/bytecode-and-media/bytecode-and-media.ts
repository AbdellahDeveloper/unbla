import type { BufferPassResult } from "../../core/types.js";

// --- 1. .NET Managed CLR ---
export function unblaDotnetManaged(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly strippedBytes: number;
}> {
  if (buffer.length < 0x40 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) {
    throw new Error("Invalid PE / .NET managed binary header");
  }
  const eLfanew = buffer.readUInt32LE(0x3c);
  const coffOff = eLfanew + 4;
  const numSections = buffer.readUInt16LE(coffOff + 2);
  const optSize = buffer.readUInt16LE(coffOff + 16);
  const secOff = coffOff + 20 + optSize;
  let maxRawEnd = 0;
  for (let i = 0; i < numSections; i += 1) {
    const s = secOff + i * 40;
    const end = buffer.readUInt32LE(s + 20) + buffer.readUInt32LE(s + 16);
    if (end > maxRawEnd) maxRawEnd = end;
  }

  const pinvokeMarker = Buffer.from("\0enclave_pinvoke_unseal_ring0_slot_", "utf8");
  const idx = buffer.indexOf(pinvokeMarker, maxRawEnd);
  if (idx === -1) {
    return {
      buffer: Buffer.from(buffer),
      stats: { bytesBefore: buffer.length, bytesAfter: buffer.length, strippedBytes: 0 },
    };
  }
  const trimmed = Buffer.from(buffer.subarray(0, idx));
  return {
    buffer: trimmed,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: trimmed.length,
      strippedBytes: buffer.length - trimmed.length,
    },
  };
}

// --- 2. JVM `.class` ---
interface JvmCpMeasure {
  readonly size: number;
  readonly slots: number;
  readonly utf8?: string;
}

function measureJvmCpEntry(buf: Buffer, offset: number): JvmCpMeasure | null {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  switch (tag) {
    case 1: {
      const len = buf.readUInt16BE(offset + 1);
      return { size: 3 + len, slots: 1, utf8: buf.subarray(offset + 3, offset + 3 + len).toString("utf8") };
    }
    case 3:
    case 4:
    case 9:
    case 10:
    case 11:
    case 12:
    case 17:
    case 18:
      return { size: 5, slots: 1 };
    case 5:
    case 6:
      return { size: 9, slots: 2 };
    case 7:
    case 8:
    case 16:
    case 19:
    case 20:
      return { size: 3, slots: 1 };
    case 15:
      return { size: 4, slots: 1 };
    default:
      return null;
  }
}

export function unblaJvmClass(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly removedConstantPoolEntries: number;
  readonly removedAttributes: number;
}> {
  if (buffer.length < 24 || buffer.readUInt32BE(0) !== 0xcafebabe) {
    throw new Error("Invalid JVM class file");
  }
  const cpCount = buffer.readUInt16BE(8);
  const cpEntries: Array<{ readonly index: number; readonly offset: number; readonly size: number; readonly slots: number; readonly utf8: string | null }> = [];
  let p = 10;
  let idx = 1;
  while (idx < cpCount) {
    const e = measureJvmCpEntry(buffer, p);
    if (!e) throw new Error(`Corrupt JVM constant pool at ${p}`);
    cpEntries.push({ index: idx, offset: p, size: e.size, slots: e.slots, utf8: e.utf8 ?? null });
    p += e.size;
    idx += e.slots;
  }
  const cpEnd = p;

  let blaCpCutoff = cpCount;
  for (const e of cpEntries) {
    if (
      e.utf8 === "BlaEnclaveDelegation" ||
      e.utf8 === "com/enclave/sgx/TeeAttestationBridge" ||
      e.utf8?.startsWith("[BLA-JVM-ENCLAVE:")
    ) {
      blaCpCutoff = Math.min(blaCpCutoff, e.index);
      break;
    }
  }

  const interfacesCount = buffer.readUInt16BE(cpEnd + 6);
  let cur = cpEnd + 8 + interfacesCount * 2;
  for (let tbl = 0; tbl < 2; tbl += 1) {
    const memberCount = buffer.readUInt16BE(cur);
    cur += 2;
    for (let m = 0; m < memberCount; m += 1) {
      const mAttrs = buffer.readUInt16BE(cur + 6);
      cur += 8;
      for (let a = 0; a < mAttrs; a += 1) {
        const aLen = buffer.readUInt32BE(cur + 2);
        cur += 6 + aLen;
      }
    }
  }

  const attrsCountOffset = cur;
  const attrsCount = buffer.readUInt16BE(cur);
  cur += 2;
  const keptAttrs: Buffer[] = [];
  let removedAttrs = 0;

  const indexToUtf8 = new Map(
    cpEntries
      .filter((e): e is typeof e & { readonly utf8: string } => e.utf8 !== null)
      .map((e) => [e.index, e.utf8])
  );
  for (let a = 0; a < attrsCount; a += 1) {
    const nameIdx = buffer.readUInt16BE(cur);
    const attrLen = buffer.readUInt32BE(cur + 2);
    const totalAttr = 6 + attrLen;
    if (indexToUtf8.get(nameIdx) === "BlaEnclaveDelegation") {
      removedAttrs += 1;
    } else {
      keptAttrs.push(buffer.subarray(cur, cur + totalAttr));
    }
    cur += totalAttr;
  }

  let keptCpEnd = cpEnd;
  let newCpCount = cpCount;
  if (blaCpCutoff < cpCount) {
    const cutEntry = cpEntries.find((e) => e.index === blaCpCutoff);
    if (cutEntry) {
      keptCpEnd = cutEntry.offset;
      newCpCount = blaCpCutoff;
    }
  }

  const headerAndCp = Buffer.concat([buffer.subarray(0, 8), Buffer.alloc(2), buffer.subarray(10, keptCpEnd)]);
  headerAndCp.writeUInt16BE(newCpCount, 8);
  const midBody = Buffer.from(buffer.subarray(cpEnd, attrsCountOffset));
  const attrsCountBuf = Buffer.alloc(2);
  attrsCountBuf.writeUInt16BE(keptAttrs.length, 0);

  const recovered = Buffer.concat([headerAndCp, midBody, attrsCountBuf, ...keptAttrs]);
  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      removedConstantPoolEntries: cpCount - newCpCount,
      removedAttributes: removedAttrs,
    },
  };
}

// --- 3. Erlang `.beam` ---
function decodeCompactU(payload: Buffer, at: number): { readonly value: number; readonly next: number } {
  const first = payload[at] ?? 0;
  if ((first & 0x08) === 0) return { value: first >> 4, next: at + 1 };
  if ((first & 0x10) === 0) return { value: ((first >> 5) << 8) | (payload[at + 1] ?? 0), next: at + 2 };
  const byteCount = (first >> 5) + 2;
  let value = 0;
  for (let i = 0; i < byteCount; i += 1) value = value * 256 + (payload[at + 1 + i] ?? 0);
  return { value, next: at + 1 + byteCount };
}

function encodeCompactU(value: number): Buffer {
  if (value < 16) return Buffer.from([(value << 4) & 0xff]);
  if (value < 0x800) return Buffer.from([0x08 | (((value >> 8) & 0x07) << 5), value & 0xff]);
  if (value <= 0xffff) return Buffer.from([0x18, (value >> 8) & 0xff, value & 0xff]);
  return Buffer.from([0x38, (value >> 16) & 0xff, (value >> 8) & 0xff, value & 0xff]);
}

function parseBeamChunks(bytes: Buffer, padded: boolean): Array<{ readonly name: string; readonly payload: Buffer }> | null {
  const chunks: Array<{ readonly name: string; readonly payload: Buffer }> = [];
  let at = 12;
  while (at < bytes.length) {
    if (at + 8 > bytes.length) return null;
    const name = bytes.subarray(at, at + 4).toString("latin1");
    const size = bytes.readUInt32BE(at + 4);
    const end = at + 8 + size;
    const next = end + (padded ? (4 - (size % 4)) % 4 : 0);
    if (next > bytes.length) return null;
    chunks.push({ name, payload: bytes.subarray(at + 8, end) });
    at = next;
  }
  return chunks;
}

export function unblaBeam(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly chunksRemoved: number;
  readonly atomsRemoved: number;
}> {
  if (
    buffer.length < 12 ||
    buffer.subarray(0, 4).toString("latin1") !== "FOR1" ||
    buffer.subarray(8, 12).toString("latin1") !== "BEAM"
  ) {
    throw new Error("Invalid Erlang BEAM container");
  }
  const rawChunks = parseBeamChunks(buffer, true) ?? parseBeamChunks(buffer, false);
  if (!rawChunks) throw new Error("Corrupt BEAM chunks");

  let chunksRemoved = 0;
  let atomsRemoved = 0;
  const keptChunks: Array<{ readonly name: string; readonly payload: Buffer }> = [];

  for (const c of rawChunks) {
    if (c.payload.includes(Buffer.from("[BLA-BEAM-SHIELD]", "utf8")) && c.name !== "AtU8" && c.name !== "Atom") {
      chunksRemoved += 1;
      continue;
    }
    if (c.name === "AtU8" || c.name === "Atom") {
      const isUtf8 = c.name === "AtU8";
      const declared = c.payload.readInt32BE(0);
      const compact = isUtf8 && declared < 0;
      const count = compact ? -declared : declared;
      const names: string[] = [];
      let at = 4;
      for (let i = 0; i < count; i += 1) {
        const sz = compact ? decodeCompactU(c.payload, at) : { value: c.payload[at] ?? 0, next: at + 1 };
        const atomBuf = c.payload.subarray(sz.next, sz.next + sz.value);
        names.push(isUtf8 ? atomBuf.toString("utf8") : atomBuf.toString("latin1"));
        at = sz.next + sz.value;
      }
      const canaryIdx = names.indexOf("bla_beam_canary");
      if (canaryIdx !== -1) {
        atomsRemoved = names.length - canaryIdx;
        const origNames = names.slice(0, canaryIdx);
        const cntBuf = Buffer.alloc(4);
        cntBuf.writeInt32BE(compact ? -origNames.length : origNames.length, 0);
        const encoded = origNames.flatMap((n) => {
          const b = Buffer.from(n, isUtf8 ? "utf8" : "latin1");
          return [compact ? encodeCompactU(b.length) : Buffer.from([b.length]), b];
        });
        keptChunks.push({ name: c.name, payload: Buffer.concat([cntBuf, ...encoded]) });
        continue;
      }
    }
    keptChunks.push(c);
  }

  const encodedChunks = keptChunks.map((c) => {
    const hdr = Buffer.alloc(8);
    hdr.write(c.name, 0, "latin1");
    hdr.writeUInt32BE(c.payload.length, 4);
    const pad = (4 - (c.payload.length % 4)) % 4;
    return Buffer.concat([hdr, c.payload, Buffer.alloc(pad, 0)]);
  });
  const body = Buffer.concat([Buffer.from("BEAM", "latin1"), ...encodedChunks]);
  const formHdr = Buffer.alloc(8);
  formHdr.write("FOR1", 0, "latin1");
  formHdr.writeUInt32BE(body.length, 4);
  const recovered = Buffer.concat([formHdr, body]);

  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      chunksRemoved,
      atomsRemoved,
    },
  };
}

// --- 4. EVM Bytecode ---
export function unblaEvmBytecode(
  buffer: Buffer,
  options: { readonly trimZeroPaddingMinRun?: number } = {}
): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly metadataStripped: boolean;
  readonly paddingTrimmed: number;
}> {
  const trimZeroPaddingMinRun = options.trimZeroPaddingMinRun ?? 64;
  if (buffer.length < 3) {
    return {
      buffer: Buffer.from(buffer),
      stats: { bytesBefore: buffer.length, bytesAfter: buffer.length, metadataStripped: false, paddingTrimmed: 0 },
    };
  }
  const cborLen = buffer.readUInt16BE(buffer.length - 2);
  const metaStart = buffer.length - 2 - cborLen;
  let end = buffer.length;
  let metadataStripped = false;
  if (cborLen > 0 && metaStart >= 0 && ((buffer[metaStart] ?? 0) >> 5) === 5) {
    const slice = buffer.subarray(metaStart, buffer.length - 2);
    if (slice.includes(Buffer.from("[BLA-EVM-SHIELD]", "utf8"))) {
      end = metaStart;
      metadataStripped = true;
    }
  }
  let code = buffer.subarray(0, end);
  let paddingTrimmed = 0;
  if (metadataStripped) {
    let run = 0;
    while (run < code.length && code[code.length - 1 - run] === 0x00) run += 1;
    if (run >= trimZeroPaddingMinRun) {
      const prevIdx = code.length - run - 1;
      const prevOp = prevIdx >= 0 ? (code[prevIdx] ?? null) : null;
      const keepOne = prevOp !== null && [0xf3, 0xfd, 0xfe, 0xff].includes(prevOp) ? 0 : 1;
      paddingTrimmed = run - keepOne;
      code = code.subarray(0, code.length - paddingTrimmed);
    }
  }
  const recovered = Buffer.from(code);
  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      metadataStripped,
      paddingTrimmed,
    },
  };
}

// --- 5. Libpcap `.pcap` / `.pcapng` ---
function isPcapBlaAnswerFlood(frame: Buffer): boolean {
  const dns = 14 + 20 + 8;
  if (frame.length < dns + 12) return false;
  if (frame.readUInt16BE(12) !== 0x0800 || frame[23] !== 17) return false;
  if (frame.readUInt16BE(34) !== 53 || frame.readUInt16BE(dns + 2) !== 0x8180) return false;
  if (frame.readUInt16BE(dns + 4) !== 1 || frame.readUInt16BE(dns + 6) < 1000) return false;
  let at = dns + 12;
  while (at < frame.length && frame[at] !== 0) {
    const labelLen = frame[at] ?? 0;
    if ((labelLen & 0xc0) !== 0) return false;
    at += labelLen + 1;
  }
  at += 5;
  return at + 2 <= frame.length && frame.readUInt16BE(at) === (0xc000 | 12);
}

export function unblaPcap(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly pcapngPassthrough?: boolean;
  readonly totalPackets?: number;
  readonly keptPackets?: number;
  readonly removedDecoys?: number;
  readonly removedFlood?: number;
}> {
  if (buffer.length < 24) throw new Error("Invalid PCAP file");
  const leMagic = buffer.readUInt32LE(0);
  if (leMagic === 0x0a0d0d0a) {
    return {
      buffer: Buffer.from(buffer),
      stats: { bytesBefore: buffer.length, bytesAfter: buffer.length, pcapngPassthrough: true },
    };
  }
  const le = leMagic === 0xa1b2c3d4 || leMagic === 0xa1b23c4d;
  const beMagic = buffer.readUInt32BE(0);
  if (!le && beMagic !== 0xa1b2c3d4 && beMagic !== 0xa1b23c4d) {
    throw new Error("Unsupported PCAP magic");
  }

  const marker = Buffer.from("[BLA-PCAP-SHIELD]", "utf8");
  const kept: Buffer[] = [buffer.subarray(0, 24)];
  let at = 24;
  let totalPackets = 0;
  let removedDecoys = 0;
  let removedFlood = 0;

  while (at + 16 <= buffer.length) {
    const incl = le ? buffer.readUInt32LE(at + 8) : buffer.readUInt32BE(at + 8);
    const next = at + 16 + incl;
    if (next > buffer.length) break;
    totalPackets += 1;
    const frame = buffer.subarray(at + 16, next);
    if (isPcapBlaAnswerFlood(frame)) {
      removedFlood += 1;
    } else if (frame.includes(marker)) {
      removedDecoys += 1;
    } else {
      kept.push(buffer.subarray(at, next));
    }
    at = next;
  }

  const recovered = Buffer.concat(kept);
  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      totalPackets,
      keptPackets: totalPackets - removedDecoys - removedFlood,
      removedDecoys,
      removedFlood,
    },
  };
}

// --- 6. NVIDIA GPU PTX ---
export function unblaGpuPtx(text: string): {
  readonly text: string;
  readonly stats: {
    readonly bytesBefore: number;
    readonly bytesAfter: number;
    readonly trailerTrimmed: boolean;
  };
} {
  const marker = "\n// [BLA-PTX-SHIELD]";
  const idx = text.indexOf(marker);
  let cleaned = idx !== -1 ? text.slice(0, idx) : text;
  if (idx === -1) {
    cleaned = cleaned
      .replace(/^\/\/ \[BLA-PTX-SHIELD\].*\r?\n?/gm, "")
      .replace(/^\/\/ DIAG: .*\r?\n?/gm, "")
      .replace(/\.visible\s+\.entry\s+bla_tarpit_kernel_\d+_[0-9a-f]+\([^)]*\)\s*\{[\s\S]*?\}\r?\n*/g, "");
  }
  if (!cleaned.endsWith("\n")) cleaned += "\n";
  return {
    text: cleaned,
    stats: {
      bytesBefore: Buffer.byteLength(text, "utf8"),
      bytesAfter: Buffer.byteLength(cleaned, "utf8"),
      trailerTrimmed: idx !== -1,
    },
  };
}

// --- 7. Microsoft UF2 Firmware ---
const UF2_BLOCK_BYTES = 512;
const UF2_MAGIC_START0 = 0x0a324655;
const UF2_MAGIC_START1 = 0x9e5d5157;
const UF2_MAGIC_END = 0x0ab16f30;
const UF2_FLAG_NOT_MAIN_FLASH = 0x00000001;
const UF2_FLAG_FILE_CONTAINER = 0x00001000;

export function unblaUf2Firmware(buffer: Buffer): BufferPassResult<{
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly blocksBefore: number;
  readonly blocksAfter: number;
  readonly removedDecoys: number;
}> {
  if (buffer.length < UF2_BLOCK_BYTES || buffer.length % UF2_BLOCK_BYTES !== 0) {
    throw new Error("Invalid UF2 firmware block alignment");
  }
  const marker = Buffer.from("[BLA-UF2-SHIELD]", "utf8");
  const kept: Buffer[] = [];
  let blocksBefore = 0;
  let removedDecoys = 0;

  for (let off = 0; off < buffer.length; off += UF2_BLOCK_BYTES) {
    const blk = buffer.subarray(off, off + UF2_BLOCK_BYTES);
    if (
      blk.readUInt32LE(0) !== UF2_MAGIC_START0 ||
      blk.readUInt32LE(4) !== UF2_MAGIC_START1 ||
      blk.readUInt32LE(UF2_BLOCK_BYTES - 4) !== UF2_MAGIC_END
    ) {
      throw new Error(`Invalid UF2 magic at offset ${off}`);
    }
    blocksBefore += 1;
    const flags = blk.readUInt32LE(8);
    const payloadLen = Math.min(blk.readUInt32LE(16), 476);
    if (
      (flags & (UF2_FLAG_NOT_MAIN_FLASH | UF2_FLAG_FILE_CONTAINER)) !== 0 &&
      blk.subarray(32, 32 + payloadLen).includes(marker)
    ) {
      removedDecoys += 1;
      continue;
    }
    kept.push(blk);
  }

  const recovered = Buffer.concat(kept);
  return {
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      blocksBefore,
      blocksAfter: kept.length,
      removedDecoys,
    },
  };
}
