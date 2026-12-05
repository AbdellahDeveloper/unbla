import crypto from "node:crypto";

const DEX_HEADER_SIZE = 0x70;
const DEX_ENDIAN_LE = 0x12345678;
const MAP_TYPE = {
  HEADER_ITEM: 0x0000,
  STRING_ID_ITEM: 0x0001,
  TYPE_ID_ITEM: 0x0002,
  PROTO_ID_ITEM: 0x0003,
  FIELD_ID_ITEM: 0x0004,
  METHOD_ID_ITEM: 0x0005,
  CLASS_DEF_ITEM: 0x0006,
  CALL_SITE_ID_ITEM: 0x0007,
  METHOD_HANDLE_ITEM: 0x0008,
  MAP_LIST: 0x1000,
  TYPE_LIST: 0x1001,
  ANNOTATION_SET_REF_LIST: 0x1002,
  ANNOTATION_SET_ITEM: 0x1003,
  CLASS_DATA_ITEM: 0x2000,
  CODE_ITEM: 0x2001,
  STRING_DATA_ITEM: 0x2002,
  DEBUG_INFO_ITEM: 0x2003,
  ANNOTATION_ITEM: 0x2004,
  ENCODED_ARRAY_ITEM: 0x2005,
  ANNOTATIONS_DIRECTORY_ITEM: 0x2006,
} as const;

const SUPPORTED_MAP_TYPES = new Set<number>(Object.values(MAP_TYPE));
const ALIGN4_TYPES = new Set<number>([
  MAP_TYPE.TYPE_LIST,
  MAP_TYPE.ANNOTATION_SET_REF_LIST,
  MAP_TYPE.ANNOTATION_SET_ITEM,
  MAP_TYPE.CODE_ITEM,
  MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM,
  MAP_TYPE.MAP_LIST,
]);
const PACKED_PTR_TYPES = new Set<number>([
  MAP_TYPE.TYPE_LIST,
  MAP_TYPE.ANNOTATION_SET_REF_LIST,
  MAP_TYPE.ANNOTATION_SET_ITEM,
  MAP_TYPE.DEBUG_INFO_ITEM,
  MAP_TYPE.ANNOTATION_ITEM,
  MAP_TYPE.ENCODED_ARRAY_ITEM,
  MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM,
]);

function align4(n: number): number {
  return (n + 3) & ~3;
}

export function adler32(buf: Buffer): number {
  let a = 1;
  let b = 0;
  for (let i = 0; i < buf.length; i += 1) {
    a = (a + (buf[i] ?? 0)) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

export function recomputeDexChecksums(buf: Buffer): Buffer {
  const out = Buffer.from(buf);
  out.writeUInt32LE(out.length >>> 0, 32);
  crypto.createHash("sha1").update(out.subarray(32)).digest().copy(out, 12);
  out.writeUInt32LE(adler32(out.subarray(12)) >>> 0, 8);
  return out;
}

function readUleb128(buf: Buffer, pos: number): { readonly value: number; readonly next: number } {
  let v = 0;
  let s = 0;
  let p = pos;
  while (p < buf.length && s < 35) {
    const b = buf[p++] ?? 0;
    v |= (b & 0x7f) << s;
    if ((b & 0x80) === 0) return { value: v >>> 0, next: p };
    s += 7;
  }
  throw new Error("Invalid DEX ULEB128");
}

function readSleb128(buf: Buffer, pos: number): { readonly value: number; readonly next: number } {
  let v = 0;
  let s = 0;
  let p = pos;
  let b = 0;
  do {
    if (p >= buf.length) throw new Error("Invalid DEX SLEB128");
    b = buf[p++] ?? 0;
    v |= (b & 0x7f) << s;
    s += 7;
  } while ((b & 0x80) !== 0 && s < 35);
  if (s < 32 && (b & 0x40) !== 0) v |= ~0 << s;
  return { value: v | 0, next: p };
}

function encodeUleb128(v: number): Buffer {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return Buffer.from(out);
}

function decodeMutf8(bytes: Buffer): string {
  const units: number[] = [];
  let i = 0;
  while (i < bytes.length) {
    const a = bytes[i++] ?? 0;
    if (a === 0) break;
    if (a < 0x80) {
      units.push(a);
    } else if ((a & 0xe0) === 0xc0) {
      const b = bytes[i++] ?? 0;
      units.push(((a & 0x1f) << 6) | (b & 0x3f));
    } else if ((a & 0xf0) === 0xe0) {
      const b = bytes[i++] ?? 0;
      const c = bytes[i++] ?? 0;
      units.push(((a & 0x0f) << 12) | ((b & 0x3f) << 6) | (c & 0x3f));
    } else {
      throw new Error("Invalid MUTF-8 byte");
    }
  }
  return String.fromCharCode(...units);
}

export function stripDexSidecarPrefix(text: string): string | null {
  let i = 0;
  while (i < text.length && text.charCodeAt(i) === 0xffff) i += 1;
  if (i === text.length) return null;
  const rest = text.slice(i);
  return rest.startsWith("bla.sidecar.v1=") ? rest.slice("bla.sidecar.v1=".length) : null;
}

function skipEncodedArray(buf: Buffer, offset: number): number {
  const sz = readUleb128(buf, offset);
  let i = sz.next;
  for (let n = 0; n < sz.value; n += 1) i = skipEncodedValue(buf, i);
  return i;
}

function skipEncodedAnnotation(buf: Buffer, offset: number): number {
  const tp = readUleb128(buf, offset);
  const sz = readUleb128(buf, tp.next);
  let i = sz.next;
  for (let n = 0; n < sz.value; n += 1) {
    i = skipEncodedValue(buf, readUleb128(buf, i).next);
  }
  return i;
}

function skipEncodedValue(buf: Buffer, offset: number): number {
  const hdr = buf[offset] ?? 0;
  const tp = hdr & 0x1f;
  const arg = (hdr >> 5) & 7;
  const i = offset + 1;
  if (tp === 0x00) return i + 1;
  if (
    tp === 0x02 || tp === 0x03 || tp === 0x04 || tp === 0x06 ||
    tp === 0x10 || tp === 0x11 || (tp >= 0x15 && tp <= 0x1b)
  ) {
    return i + arg + 1;
  }
  if (tp === 0x1c) return skipEncodedArray(buf, i);
  if (tp === 0x1d) return skipEncodedAnnotation(buf, i);
  if (tp === 0x1e || tp === 0x1f) return i;
  throw new Error(`Unsupported DEX encoded_value type 0x${tp.toString(16)}`);
}

function sizeOfDebugInfo(buf: Buffer, offset: number): number {
  let i = readUleb128(buf, offset).next;
  const params = readUleb128(buf, i);
  i = params.next;
  for (let n = 0; n < params.value; n += 1) i = readUleb128(buf, i).next;
  for (;;) {
    const op = buf[i++] ?? 0;
    if (op === 0x00) return i - offset;
    if (op === 0x01 || op === 0x05 || op === 0x06 || op === 0x09) i = readUleb128(buf, i).next;
    else if (op === 0x02) i = readSleb128(buf, i).next;
    else if (op === 0x03) {
      i = readUleb128(buf, readUleb128(buf, readUleb128(buf, i).next).next).next;
    } else if (op === 0x04) {
      i = readUleb128(buf, readUleb128(buf, readUleb128(buf, readUleb128(buf, i).next).next).next).next;
    } else if (op !== 0x07 && op !== 0x08 && op < 0x0a) {
      throw new Error(`Unsupported debug_info opcode 0x${op.toString(16)}`);
    }
  }
}

function sizeOfCodeItem(buf: Buffer, offset: number): number {
  const triesSize = buf.readUInt16LE(offset + 6);
  const insnsSize = buf.readUInt32LE(offset + 12);
  let i = offset + 16 + insnsSize * 2;
  if (triesSize > 0 && insnsSize % 2 === 1) i += 2;
  if (triesSize > 0) {
    i += triesSize * 8;
    const cnt = readUleb128(buf, i);
    i = cnt.next;
    for (let n = 0; n < cnt.value; n += 1) {
      const signed = readSleb128(buf, i);
      i = signed.next;
      for (let t = 0; t < Math.abs(signed.value); t += 1) {
        i = readUleb128(buf, readUleb128(buf, i).next).next;
      }
      if (signed.value <= 0) i = readUleb128(buf, i).next;
    }
  }
  return i - offset;
}

function ptrItemSize(type: number, buf: Buffer, offset: number): number {
  if (type === MAP_TYPE.TYPE_LIST) return align4(4 + buf.readUInt32LE(offset) * 2);
  if (type === MAP_TYPE.ANNOTATION_SET_ITEM || type === MAP_TYPE.ANNOTATION_SET_REF_LIST) {
    return 4 + buf.readUInt32LE(offset) * 4;
  }
  if (type === MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM) {
    const f = buf.readUInt32LE(offset + 4);
    const m = buf.readUInt32LE(offset + 8);
    const p = buf.readUInt32LE(offset + 12);
    return 16 + (f + m + p) * 8;
  }
  if (type === MAP_TYPE.ANNOTATION_ITEM) return skipEncodedAnnotation(buf, offset + 1) - offset;
  if (type === MAP_TYPE.ENCODED_ARRAY_ITEM) return skipEncodedArray(buf, offset) - offset;
  if (type === MAP_TYPE.DEBUG_INFO_ITEM) return sizeOfDebugInfo(buf, offset);
  throw new Error(`Unsupported pointer map type 0x${type.toString(16)}`);
}

function pointerOffsetsInItem(type: number, raw: Buffer): number[] {
  const offs: number[] = [];
  if (type === MAP_TYPE.ANNOTATION_SET_ITEM || type === MAP_TYPE.ANNOTATION_SET_REF_LIST) {
    const n = raw.readUInt32LE(0);
    for (let i = 0; i < n; i += 1) offs.push(4 + i * 4);
  } else if (type === MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM) {
    if (raw.readUInt32LE(0) !== 0) offs.push(0);
    const f = raw.readUInt32LE(4);
    const m = raw.readUInt32LE(8);
    const p = raw.readUInt32LE(12);
    for (let i = 0; i < f + m + p; i += 1) offs.push(16 + i * 8 + 4);
  }
  return offs;
}

/**
 * Drop trailing sort-last `bla.sidecar.v1=` strings from a structurally valid DEX string pool.
 */
export function dropDexSidecarStrings(
  buf: Buffer
): { readonly buffer: Buffer; readonly strippedStrings: number } | null {
  if (buf.length < DEX_HEADER_SIZE) return null;
  if (buf.readUInt32LE(36) !== DEX_HEADER_SIZE || buf.readUInt32LE(40) !== DEX_ENDIAN_LE) return null;
  const fileSize = buf.readUInt32LE(32);
  if (fileSize > buf.length) return null;
  const linkSize = buf.readUInt32LE(44);
  const mapOff = buf.readUInt32LE(52);
  if (linkSize !== 0 || mapOff === 0 || mapOff + 4 > fileSize) return null;

  try {
    const strCnt = buf.readUInt32LE(56);
    const strOff = buf.readUInt32LE(60);
    const typeCnt = buf.readUInt32LE(64);
    const typeOff = buf.readUInt32LE(68);
    const protoCnt = buf.readUInt32LE(72);
    const protoOff = buf.readUInt32LE(76);
    const fieldCnt = buf.readUInt32LE(80);
    const fieldOff = buf.readUInt32LE(84);
    const methodCnt = buf.readUInt32LE(88);
    const methodOff = buf.readUInt32LE(92);
    const classCnt = buf.readUInt32LE(96);
    const classOff = buf.readUInt32LE(100);
    const dataSize = buf.readUInt32LE(104);
    const dataOff = buf.readUInt32LE(108);

    const mapCnt = buf.readUInt32LE(mapOff);
    const map: Array<{ readonly type: number; readonly size: number; readonly offset: number }> = [];
    for (let i = 0; i < mapCnt; i += 1) {
      const at = mapOff + 4 + i * 12;
      const item = {
        type: buf.readUInt16LE(at),
        size: buf.readUInt32LE(at + 4),
        offset: buf.readUInt32LE(at + 8),
      };
      if (!SUPPORTED_MAP_TYPES.has(item.type)) return null;
      map.push(item);
    }

    const strings: Array<{ readonly dataOff: number; readonly text: string; readonly raw: Buffer }> = [];
    for (let i = 0; i < strCnt; i += 1) {
      const doff = buf.readUInt32LE(strOff + i * 4);
      const u = readUleb128(buf, doff);
      let end = u.next;
      while (end < buf.length && buf[end] !== 0) end += 1;
      const text = decodeMutf8(buf.subarray(u.next, end));
      strings.push({ dataOff: doff, text, raw: Buffer.from(buf.subarray(doff, end + 1)) });
    }

    const keptStrings = strings.filter((s) => stripDexSidecarPrefix(s.text) === null);
    const strippedCount = strings.length - keptStrings.length;
    if (strippedCount === 0) return { buffer: Buffer.from(buf), strippedStrings: 0 };
    for (let i = 0; i < keptStrings.length; i += 1) {
      if (keptStrings[i]?.text !== strings[i]?.text) return null;
    }

    const typeIds: number[] = [];
    for (let i = 0; i < typeCnt; i += 1) typeIds.push(buf.readUInt32LE(typeOff + i * 4));
    const protoIds: Array<{ readonly shorty: number; readonly ret: number; readonly paramsOff: number }> = [];
    for (let i = 0; i < protoCnt; i += 1) {
      const p = protoOff + i * 12;
      protoIds.push({ shorty: buf.readUInt32LE(p), ret: buf.readUInt32LE(p + 4), paramsOff: buf.readUInt32LE(p + 8) });
    }
    const fieldIds: Array<{ readonly cls: number; readonly typ: number; readonly name: number }> = [];
    for (let i = 0; i < fieldCnt; i += 1) {
      const p = fieldOff + i * 8;
      fieldIds.push({ cls: buf.readUInt16LE(p), typ: buf.readUInt16LE(p + 2), name: buf.readUInt32LE(p + 4) });
    }
    const methodIds: Array<{ readonly cls: number; readonly proto: number; readonly name: number }> = [];
    for (let i = 0; i < methodCnt; i += 1) {
      const p = methodOff + i * 8;
      methodIds.push({ cls: buf.readUInt16LE(p), proto: buf.readUInt16LE(p + 2), name: buf.readUInt32LE(p + 4) });
    }
    const classDefs: Array<{
      readonly cls: number;
      readonly acc: number;
      readonly sup: number;
      readonly ifaceOff: number;
      readonly srcIdx: number;
      readonly annOff: number;
      readonly cdOff: number;
      readonly svOff: number;
    }> = [];
    for (let i = 0; i < classCnt; i += 1) {
      const p = classOff + i * 32;
      classDefs.push({
        cls: buf.readUInt32LE(p),
        acc: buf.readUInt32LE(p + 4),
        sup: buf.readUInt32LE(p + 8),
        ifaceOff: buf.readUInt32LE(p + 12),
        srcIdx: buf.readUInt32LE(p + 16),
        annOff: buf.readUInt32LE(p + 20),
        cdOff: buf.readUInt32LE(p + 24),
        svOff: buf.readUInt32LE(p + 28),
      });
    }
    const callSiteMap = map.find((m) => m.type === MAP_TYPE.CALL_SITE_ID_ITEM);
    const callSiteIds: number[] = [];
    if (callSiteMap) {
      for (let i = 0; i < callSiteMap.size; i += 1) callSiteIds.push(buf.readUInt32LE(callSiteMap.offset + i * 4));
    }
    const mhMap = map.find((m) => m.type === MAP_TYPE.METHOD_HANDLE_ITEM);
    const methodHandles: Array<{ readonly typ: number; readonly id: number }> = [];
    if (mhMap) {
      for (let i = 0; i < mhMap.size; i += 1) {
        const p = mhMap.offset + i * 8;
        methodHandles.push({ typ: buf.readUInt16LE(p), id: buf.readUInt16LE(p + 4) });
      }
    }

    interface FieldEntry { readonly idxDiff: number; readonly acc: number }
    interface MethodEntry { readonly idxDiff: number; readonly acc: number; readonly codeOff: number }
    const classData: Array<{
      readonly offset: number;
      readonly sf: FieldEntry[];
      readonly inf: FieldEntry[];
      readonly dm: MethodEntry[];
      readonly vm: MethodEntry[];
    }> = [];
    const seenCd = new Set<number>();
    for (const d of classDefs) {
      if (d.cdOff === 0 || seenCd.has(d.cdOff)) continue;
      seenCd.add(d.cdOff);
      let p = d.cdOff;
      const sf = readUleb128(buf, p); p = sf.next;
      const inf = readUleb128(buf, p); p = inf.next;
      const dm = readUleb128(buf, p); p = dm.next;
      const vm = readUleb128(buf, p); p = vm.next;
      const readF = (n: number): FieldEntry[] => {
        const arr: FieldEntry[] = [];
        for (let k = 0; k < n; k += 1) {
          const a = readUleb128(buf, p); p = a.next;
          const b = readUleb128(buf, p); p = b.next;
          arr.push({ idxDiff: a.value, acc: b.value });
        }
        return arr;
      };
      const readM = (n: number): MethodEntry[] => {
        const arr: MethodEntry[] = [];
        for (let k = 0; k < n; k += 1) {
          const a = readUleb128(buf, p); p = a.next;
          const b = readUleb128(buf, p); p = b.next;
          const c = readUleb128(buf, p); p = c.next;
          arr.push({ idxDiff: a.value, acc: b.value, codeOff: c.value });
        }
        return arr;
      };
      classData.push({
        offset: d.cdOff,
        sf: readF(sf.value),
        inf: readF(inf.value),
        dm: readM(dm.value),
        vm: readM(vm.value),
      });
    }

    const codeItems: Array<{ readonly offset: number; readonly debugInfoOff: number; readonly raw: Buffer }> = [];
    const seenCode = new Set<number>();
    for (const cd of classData) {
      for (const m of [...cd.dm, ...cd.vm]) {
        if (m.codeOff === 0 || seenCode.has(m.codeOff)) continue;
        seenCode.add(m.codeOff);
        const sz = sizeOfCodeItem(buf, m.codeOff);
        const raw = Buffer.from(buf.subarray(m.codeOff, m.codeOff + sz));
        codeItems.push({ offset: m.codeOff, debugInfoOff: raw.readUInt32LE(8), raw });
      }
    }

    const pointerItems: Array<{ readonly type: number; readonly offset: number; readonly raw: Buffer }> = [];
    const seenPtr = new Set<string>();
    const addPtr = (type: number, off: number): void => {
      if (off === 0) return;
      const key = `${type}:${off}`;
      if (seenPtr.has(key)) return;
      seenPtr.add(key);
      const sz = ptrItemSize(type, buf, off);
      pointerItems.push({ type, offset: off, raw: Buffer.from(buf.subarray(off, off + sz)) });
    };
    for (const p of protoIds) addPtr(MAP_TYPE.TYPE_LIST, p.paramsOff);
    for (const d of classDefs) {
      addPtr(MAP_TYPE.TYPE_LIST, d.ifaceOff);
      addPtr(MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM, d.annOff);
      addPtr(MAP_TYPE.ENCODED_ARRAY_ITEM, d.svOff);
    }
    for (const off of callSiteIds) addPtr(MAP_TYPE.ENCODED_ARRAY_ITEM, off);
    for (const c of codeItems) addPtr(MAP_TYPE.DEBUG_INFO_ITEM, c.debugInfoOff);
    for (const item of pointerItems.filter((p) => p.type === MAP_TYPE.ANNOTATIONS_DIRECTORY_ITEM)) {
      addPtr(MAP_TYPE.ANNOTATION_SET_ITEM, item.raw.readUInt32LE(0));
      const f = item.raw.readUInt32LE(4), m = item.raw.readUInt32LE(8), p = item.raw.readUInt32LE(12);
      for (let k = 0; k < f + m; k += 1) addPtr(MAP_TYPE.ANNOTATION_SET_ITEM, item.raw.readUInt32LE(16 + k * 8 + 4));
      for (let k = 0; k < p; k += 1) addPtr(MAP_TYPE.ANNOTATION_SET_REF_LIST, item.raw.readUInt32LE(16 + (f + m + k) * 8 + 4));
    }
    for (const item of pointerItems.filter((p) => p.type === MAP_TYPE.ANNOTATION_SET_REF_LIST)) {
      const sz = item.raw.readUInt32LE(0);
      for (let k = 0; k < sz; k += 1) addPtr(MAP_TYPE.ANNOTATION_SET_ITEM, item.raw.readUInt32LE(4 + k * 4));
    }
    for (const item of pointerItems.filter((p) => p.type === MAP_TYPE.ANNOTATION_SET_ITEM)) {
      const sz = item.raw.readUInt32LE(0);
      for (let k = 0; k < sz; k += 1) addPtr(MAP_TYPE.ANNOTATION_ITEM, item.raw.readUInt32LE(4 + k * 4));
    }
    for (const item of map) {
      if (!PACKED_PTR_TYPES.has(item.type) || item.size === 0) continue;
      let cur = item.offset;
      for (let k = 0; k < item.size; k += 1) {
        if (ALIGN4_TYPES.has(item.type)) cur = align4(cur);
        addPtr(item.type, cur);
        cur += ptrItemSize(item.type, buf, cur);
      }
    }

    const newStrIdsOff = DEX_HEADER_SIZE;
    const newTypeIdsOff = newStrIdsOff + keptStrings.length * 4;
    const newProtoIdsOff = newTypeIdsOff + typeIds.length * 4;
    const newFieldIdsOff = newProtoIdsOff + protoIds.length * 12;
    const newMethodIdsOff = newFieldIdsOff + fieldIds.length * 8;
    const newClassDefsOff = newMethodIdsOff + methodIds.length * 8;
    const newCallSiteOff = newClassDefsOff + classDefs.length * 32;
    const newMhOff = newCallSiteOff + callSiteIds.length * 4;
    const idsEnd = newMhOff + methodHandles.length * 8;
    const newDataOff = align4(idsEnd);

    type PlannedEntry = {
      readonly type: number;
      readonly oldOff: number;
      readonly align: boolean;
      build(remapFn: (old: number) => number): Buffer;
    };

    const planned: PlannedEntry[] = [
      ...keptStrings.map((s) => ({
        type: MAP_TYPE.STRING_DATA_ITEM,
        oldOff: s.dataOff,
        align: false,
        build: () => s.raw,
      })),
      ...pointerItems.map((p) => ({
        type: p.type,
        oldOff: p.offset,
        align: ALIGN4_TYPES.has(p.type),
        build: (remapFn: (old: number) => number) => {
          const outP = Buffer.from(p.raw);
          for (const po of pointerOffsetsInItem(p.type, outP)) {
            const ov = outP.readUInt32LE(po);
            if (ov !== 0) outP.writeUInt32LE(remapFn(ov), po);
          }
          return outP;
        },
      })),
      ...codeItems.map((c) => ({
        type: MAP_TYPE.CODE_ITEM,
        oldOff: c.offset,
        align: true,
        build: (remapFn: (old: number) => number) => {
          const outC = Buffer.from(c.raw);
          outC.writeUInt32LE(c.debugInfoOff === 0 ? 0 : remapFn(c.debugInfoOff), 8);
          return outC;
        },
      })),
      ...classData.map((cd) => ({
        type: MAP_TYPE.CLASS_DATA_ITEM,
        oldOff: cd.offset,
        align: false,
        build: (remapFn: (old: number) => number) =>
          Buffer.concat([
            encodeUleb128(cd.sf.length),
            encodeUleb128(cd.inf.length),
            encodeUleb128(cd.dm.length),
            encodeUleb128(cd.vm.length),
            ...cd.sf.flatMap((f) => [encodeUleb128(f.idxDiff), encodeUleb128(f.acc)]),
            ...cd.inf.flatMap((f) => [encodeUleb128(f.idxDiff), encodeUleb128(f.acc)]),
            ...cd.dm.flatMap((m) => [encodeUleb128(m.idxDiff), encodeUleb128(m.acc), encodeUleb128(m.codeOff === 0 ? 0 : remapFn(m.codeOff))]),
            ...cd.vm.flatMap((m) => [encodeUleb128(m.idxDiff), encodeUleb128(m.acc), encodeUleb128(m.codeOff === 0 ? 0 : remapFn(m.codeOff))]),
          ]),
      })),
    ].sort((a, b) => a.type - b.type || a.oldOff - b.oldOff);

    const oldToNew = new Map<number, number>();
    const typeFirstNew = new Map<number, number>();
    const typeCounts = new Map<number, number>();
    let cursor = newDataOff;
    for (const item of planned) {
      if (item.align) cursor = align4(cursor);
      oldToNew.set(item.oldOff, cursor);
      if (!typeFirstNew.has(item.type)) typeFirstNew.set(item.type, cursor);
      typeCounts.set(item.type, (typeCounts.get(item.type) ?? 0) + 1);
      cursor += item.build((x) => x).length;
    }
    const remap = (old: number): number => {
      if (old === 0) return 0;
      const v = oldToNew.get(old);
      if (v === undefined) throw new Error(`Missing DEX offset remap for ${old}`);
      return v;
    };

    const chunks: Array<{ readonly off: number; readonly buf: Buffer }> = [];
    cursor = newDataOff;
    for (const item of planned) {
      if (item.align) {
        const next = align4(cursor);
        if (next > cursor) chunks.push({ off: cursor, buf: Buffer.alloc(next - cursor, 0) });
        cursor = next;
      }
      const b = item.build(remap);
      chunks.push({ off: cursor, buf: b });
      cursor += b.length;
    }
    const newMapOff = align4(cursor);
    if (newMapOff > cursor) chunks.push({ off: cursor, buf: Buffer.alloc(newMapOff - cursor, 0) });

    const newMap: Array<{ readonly type: number; readonly size: number; readonly offset: number }> = [
      { type: MAP_TYPE.HEADER_ITEM, size: 1, offset: 0 },
      { type: MAP_TYPE.STRING_ID_ITEM, size: keptStrings.length, offset: newStrIdsOff },
    ];
    if (typeIds.length) newMap.push({ type: MAP_TYPE.TYPE_ID_ITEM, size: typeIds.length, offset: newTypeIdsOff });
    if (protoIds.length) newMap.push({ type: MAP_TYPE.PROTO_ID_ITEM, size: protoIds.length, offset: newProtoIdsOff });
    if (fieldIds.length) newMap.push({ type: MAP_TYPE.FIELD_ID_ITEM, size: fieldIds.length, offset: newFieldIdsOff });
    if (methodIds.length) newMap.push({ type: MAP_TYPE.METHOD_ID_ITEM, size: methodIds.length, offset: newMethodIdsOff });
    if (classDefs.length) newMap.push({ type: MAP_TYPE.CLASS_DEF_ITEM, size: classDefs.length, offset: newClassDefsOff });
    if (callSiteIds.length) newMap.push({ type: MAP_TYPE.CALL_SITE_ID_ITEM, size: callSiteIds.length, offset: newCallSiteOff });
    if (methodHandles.length) newMap.push({ type: MAP_TYPE.METHOD_HANDLE_ITEM, size: methodHandles.length, offset: newMhOff });
    for (const [tp, off] of typeFirstNew) {
      newMap.push({ type: tp, size: typeCounts.get(tp) ?? 0, offset: off });
    }
    newMap.push({ type: MAP_TYPE.MAP_LIST, size: 1, offset: newMapOff });
    newMap.sort((a, b) => a.offset - b.offset);

    const mapBuf = Buffer.alloc(4 + newMap.length * 12);
    mapBuf.writeUInt32LE(newMap.length, 0);
    for (let i = 0; i < newMap.length; i += 1) {
      const m = newMap[i];
      if (!m) continue;
      const p = 4 + i * 12;
      mapBuf.writeUInt16LE(m.type, p);
      mapBuf.writeUInt32LE(m.size, p + 4);
      mapBuf.writeUInt32LE(m.offset, p + 8);
    }

    const structuredEnd = newMapOff + mapBuf.length;
    const trailer = buf.subarray(dataOff + dataSize, fileSize);
    const out = Buffer.alloc(structuredEnd + trailer.length, 0);
    buf.subarray(0, 8).copy(out, 0);
    out.writeUInt32LE(DEX_HEADER_SIZE, 36);
    out.writeUInt32LE(DEX_ENDIAN_LE, 40);
    out.writeUInt32LE(newMapOff, 52);
    out.writeUInt32LE(keptStrings.length, 56);
    out.writeUInt32LE(keptStrings.length ? newStrIdsOff : 0, 60);
    out.writeUInt32LE(typeIds.length, 64);
    out.writeUInt32LE(typeIds.length ? newTypeIdsOff : 0, 68);
    out.writeUInt32LE(protoIds.length, 72);
    out.writeUInt32LE(protoIds.length ? newProtoIdsOff : 0, 76);
    out.writeUInt32LE(fieldIds.length, 80);
    out.writeUInt32LE(fieldIds.length ? newFieldIdsOff : 0, 84);
    out.writeUInt32LE(methodIds.length, 88);
    out.writeUInt32LE(methodIds.length ? newMethodIdsOff : 0, 92);
    out.writeUInt32LE(classDefs.length, 96);
    out.writeUInt32LE(classDefs.length ? newClassDefsOff : 0, 100);
    out.writeUInt32LE(structuredEnd - newDataOff, 104);
    out.writeUInt32LE(newDataOff, 108);

    let at = newStrIdsOff;
    for (const s of keptStrings) { out.writeUInt32LE(remap(s.dataOff), at); at += 4; }
    for (const tid of typeIds) { out.writeUInt32LE(tid, at); at += 4; }
    for (const pr of protoIds) {
      out.writeUInt32LE(pr.shorty, at);
      out.writeUInt32LE(pr.ret, at + 4);
      out.writeUInt32LE(pr.paramsOff === 0 ? 0 : remap(pr.paramsOff), at + 8);
      at += 12;
    }
    for (const f of fieldIds) {
      out.writeUInt16LE(f.cls, at); out.writeUInt16LE(f.typ, at + 2); out.writeUInt32LE(f.name, at + 4);
      at += 8;
    }
    for (const m of methodIds) {
      out.writeUInt16LE(m.cls, at); out.writeUInt16LE(m.proto, at + 2); out.writeUInt32LE(m.name, at + 4);
      at += 8;
    }
    for (const d of classDefs) {
      out.writeUInt32LE(d.cls, at); out.writeUInt32LE(d.acc, at + 4); out.writeUInt32LE(d.sup, at + 8);
      out.writeUInt32LE(d.ifaceOff === 0 ? 0 : remap(d.ifaceOff), at + 12);
      out.writeUInt32LE(d.srcIdx, at + 16);
      out.writeUInt32LE(d.annOff === 0 ? 0 : remap(d.annOff), at + 20);
      out.writeUInt32LE(d.cdOff === 0 ? 0 : remap(d.cdOff), at + 24);
      out.writeUInt32LE(d.svOff === 0 ? 0 : remap(d.svOff), at + 28);
      at += 32;
    }
    for (const off of callSiteIds) { out.writeUInt32LE(remap(off), at); at += 4; }
    for (const mh of methodHandles) {
      out.writeUInt16LE(mh.typ, at); out.writeUInt16LE(0, at + 2); out.writeUInt16LE(mh.id, at + 4); out.writeUInt16LE(0, at + 6);
      at += 8;
    }
    for (const ch of chunks) ch.buf.copy(out, ch.off);
    mapBuf.copy(out, newMapOff);
    if (trailer.length > 0) trailer.copy(out, structuredEnd);

    return { buffer: recomputeDexChecksums(out), strippedStrings: strippedCount };
  } catch {
    return null;
  }
}
