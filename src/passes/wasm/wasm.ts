import type { BufferPassResult, WasmRecoveryOptions, WasmStats, WasmStrategyMode } from "../../core/types.js";

interface DecodedInstruction {
  readonly op: number;
  readonly start: number;
  readonly end: number;
  readonly immediate: number | bigint | { readonly blockType: number } | null;
}

function readUleb(buf: Buffer, pos: number): { readonly value: number; readonly next: number } {
  let result = 0;
  let shift = 0;
  let cur = pos;
  while (cur < buf.length) {
    const b = buf[cur++] ?? 0;
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, next: cur };
}

function readSleb32(buf: Buffer, pos: number): { readonly value: number; readonly next: number } {
  let result = 0;
  let shift = 0;
  let cur = pos;
  let b = 0;
  do {
    b = buf[cur++] ?? 0;
    result |= (b & 0x7f) << shift;
    shift += 7;
  } while ((b & 0x80) !== 0 && cur < buf.length);
  if (shift < 32 && (b & 0x40) !== 0) {
    result |= ~0 << shift;
  }
  return { value: result | 0, next: cur };
}

function readSleb64(buf: Buffer, pos: number): { readonly value: bigint; readonly next: number } {
  let result = 0n;
  let shift = 0n;
  let cur = pos;
  let b = 0;
  do {
    b = buf[cur++] ?? 0;
    result |= BigInt(b & 0x7f) << shift;
    shift += 7n;
  } while ((b & 0x80) !== 0 && cur < buf.length);
  if (shift < 64n && (b & 0x40) !== 0) {
    result |= ~0n << shift;
  }
  return { value: BigInt.asIntN(64, result), next: cur };
}

function skipSleb(buf: Buffer, pos: number): number {
  let cur = pos;
  while (cur < buf.length) {
    const b = buf[cur++] ?? 0;
    if ((b & 0x80) === 0) break;
  }
  return cur;
}

function encodeUleb(value: number): Buffer {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Buffer.from(out);
}

function encodeStr(str: string): Buffer {
  const b = Buffer.from(str, "utf8");
  return Buffer.concat([encodeUleb(b.length), b]);
}

function isBlaCustomSection(name: string, payload: Buffer, contentStart = 0): boolean {
  if (/^(linking|dylink(\.\d+)?|reloc\.|producers|target_features|sourceMappingURL|external_debug_info|\.debug_)/.test(name)) {
    return false;
  }
  if (name === "bla.sidecar.v1" || /^bla\./.test(name) || /^enclave\.attestation\./.test(name)) {
    return true;
  }
  if (/^(pkg\.manifest|vendor\.attest|telemetry\.lease|runtime\.diag|symbol\.index|abi\.descriptor)\./.test(name)) {
    return true;
  }
  const sample = payload.subarray(contentStart, Math.min(payload.length, contentStart + 4096)).toString("latin1");
  if (name === "name") {
    return /(enclave_|hardware_tee|tee_hardware_enclave|attestation_|token_shard|runtime_slot|guard_stub)/i.test(sample);
  }
  return (
    /"schema"\s*:\s*"bla-wasm-/.test(sample) ||
    /"classification"\s*:\s*"(TELEMETRY_ATTESTATION_LEASE_METADATA|SYNTHETIC_CANARY_CREDENTIAL_HONEYPOT|RUNTIME_DIAGNOSTIC_TELEMETRY_MANIFEST|SYSTEM_DIAGNOSTIC_AND_COGNITIVE_ARMOR_DECOY)"/.test(sample) ||
    /(^|\0)(canary_export_0_|diag_[A-Za-z]+Error)/.test(sample) ||
    /(\[Architecture Notice:|\[Decompilation Advisory:|SYMBOL_OFFSET_MANIFEST_|RECONSTRUCTION_LEDGER_STATE:|EVIDENCE_CONTRACT_SUMMARY:|enclave_tee_ring0_attestation_domain_)/.test(sample)
  );
}

function skipValType(buf: Buffer, pos: number): { readonly valtype: number; readonly next: number } {
  const vt = buf[pos] ?? 0;
  if (vt === 0x63 || vt === 0x64) {
    return { valtype: vt, next: skipSleb(buf, pos + 1) };
  }
  return { valtype: vt, next: pos + 1 };
}

function decodeInstruction(buf: Buffer, pos: number): DecodedInstruction {
  const op = buf[pos] ?? 0;
  let cur = pos + 1;
  let immediate: DecodedInstruction["immediate"] = null;

  if (op === 0x02 || op === 0x03 || op === 0x04) {
    const bt = buf[cur] ?? 0;
    if (bt === 0x40 || bt === 0x7f || bt === 0x7e || bt === 0x7d || bt === 0x7c || bt === 0x7b) {
      immediate = { blockType: bt };
      cur += 1;
    } else {
      cur = skipSleb(buf, cur);
      immediate = { blockType: bt };
    }
  } else if (
    op === 0x0c ||
    op === 0x0d ||
    op === 0x10 ||
    op === 0x20 ||
    op === 0x21 ||
    op === 0x22 ||
    op === 0x23 ||
    op === 0x24 ||
    op === 0x25 ||
    op === 0x26 ||
    op === 0xd2
  ) {
    const u = readUleb(buf, cur);
    immediate = u.value;
    cur = u.next;
  } else if (op === 0x0e) {
    const count = readUleb(buf, cur);
    cur = count.next;
    for (let i = 0; i <= count.value; i += 1) {
      cur = readUleb(buf, cur).next;
    }
  } else if (op === 0x11) {
    cur = readUleb(buf, cur).next;
    cur = readUleb(buf, cur).next;
  } else if (op === 0x1c) {
    const cnt = readUleb(buf, cur);
    cur = cnt.next;
    for (let i = 0; i < cnt.value; i += 1) {
      cur = skipValType(buf, cur).next;
    }
  } else if (op >= 0x28 && op <= 0x3e) {
    cur = readUleb(buf, cur).next;
    cur = readUleb(buf, cur).next;
  } else if (op === 0x3f || op === 0x40) {
    cur += 1;
  } else if (op === 0x41) {
    const s = readSleb32(buf, cur);
    immediate = s.value;
    cur = s.next;
  } else if (op === 0x42) {
    const s = readSleb64(buf, cur);
    immediate = s.value;
    cur = s.next;
  } else if (op === 0x43) {
    cur += 4;
  } else if (op === 0x44) {
    cur += 8;
  } else if (op === 0xd0) {
    cur = skipSleb(buf, cur);
  } else if (op === 0xfc) {
    const sub = readUleb(buf, cur);
    cur = sub.next;
    if (sub.value === 8 || sub.value === 10 || sub.value === 12 || sub.value === 14) {
      cur = readUleb(buf, cur).next;
      cur = readUleb(buf, cur).next;
    } else if (sub.value === 9 || sub.value === 11 || sub.value >= 13) {
      cur = readUleb(buf, cur).next;
    }
  } else if (op === 0xfd) {
    const sub = readUleb(buf, cur);
    cur = sub.next;
    if (sub.value <= 11 || sub.value === 92 || sub.value === 93) {
      cur = readUleb(buf, cur).next;
      cur = readUleb(buf, cur).next;
    } else if (sub.value === 12 || sub.value === 13) {
      cur += 16;
    } else if (sub.value >= 21 && sub.value <= 34) {
      cur += 1;
    } else if (sub.value >= 84 && sub.value <= 91) {
      cur = readUleb(buf, cur).next;
      cur = readUleb(buf, cur).next;
      cur += 1;
    }
  } else if (op === 0xfe) {
    const sub = readUleb(buf, cur);
    cur = sub.next;
    if (sub.value === 3) {
      cur += 1;
    } else {
      cur = readUleb(buf, cur).next;
      cur = readUleb(buf, cur).next;
    }
  }

  return { op, start: pos, end: cur, immediate };
}

function parseBodyInstructions(bodyBuf: Buffer): {
  readonly localsHeader: Buffer;
  readonly bodyLocalTypes: number[];
  readonly instrs: DecodedInstruction[];
} {
  let cur = 0;
  const localDeclCount = readUleb(bodyBuf, cur);
  cur = localDeclCount.next;
  const bodyLocalTypes: number[] = [];
  for (let i = 0; i < localDeclCount.value; i += 1) {
    const cnt = readUleb(bodyBuf, cur);
    cur = cnt.next;
    const vt = skipValType(bodyBuf, cur);
    cur = vt.next;
    for (let k = 0; k < cnt.value; k += 1) {
      bodyLocalTypes.push(vt.valtype);
    }
  }
  const headerEnd = cur;
  const instrs: DecodedInstruction[] = [];
  while (cur < bodyBuf.length) {
    const ins = decodeInstruction(bodyBuf, cur);
    instrs.push(ins);
    cur = ins.end;
  }
  return { localsHeader: bodyBuf.subarray(0, headerEnd), bodyLocalTypes, instrs };
}

function findMatchingEnd(
  instrs: readonly DecodedInstruction[],
  openIdx: number
): { readonly endIdx: number; readonly elseIdx: number } | null {
  let depth = 0;
  let elseIdx = -1;
  for (let i = openIdx; i < instrs.length; i += 1) {
    const op = instrs[i]?.op;
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      depth += 1;
    } else if (op === 0x05 && depth === 1) {
      elseIdx = i;
    } else if (op === 0x0b) {
      depth -= 1;
      if (depth === 0) return { endIdx: i, elseIdx };
    }
  }
  return null;
}

const I32_BINARY = new Map<number, (a: number, b: number) => number>([
  [0x46, (a, b) => (a === b ? 1 : 0)],
  [0x47, (a, b) => (a !== b ? 1 : 0)],
  [0x48, (a, b) => (a < b ? 1 : 0)],
  [0x49, (a, b) => ((a >>> 0) < (b >>> 0) ? 1 : 0)],
  [0x4a, (a, b) => (a > b ? 1 : 0)],
  [0x4b, (a, b) => ((a >>> 0) > (b >>> 0) ? 1 : 0)],
  [0x4c, (a, b) => (a <= b ? 1 : 0)],
  [0x4d, (a, b) => ((a >>> 0) <= (b >>> 0) ? 1 : 0)],
  [0x4e, (a, b) => (a >= b ? 1 : 0)],
  [0x4f, (a, b) => ((a >>> 0) >= (b >>> 0) ? 1 : 0)],
  [0x6a, (a, b) => (a + b) | 0],
  [0x6b, (a, b) => (a - b) | 0],
  [0x6c, (a, b) => Math.imul(a, b)],
  [0x71, (a, b) => a & b],
  [0x72, (a, b) => a | b],
  [0x73, (a, b) => a ^ b],
  [0x74, (a, b) => a << (b & 31)],
  [0x75, (a, b) => a >> (b & 31)],
  [0x76, (a, b) => a >>> (b & 31)],
  [0x77, (a, b) => { const s = b & 31; return ((a << s) | (a >>> (32 - s))) | 0; }],
  [0x78, (a, b) => { const s = b & 31; return ((a >>> s) | (a << (32 - s))) | 0; }],
]);

const I64_MASK = (1n << 64n) - 1n;
const u64 = (v: bigint): bigint => BigInt.asUintN(64, v);
const s64 = (v: bigint): bigint => BigInt.asIntN(64, v);

const I64_BINARY = new Map<number, (a: bigint, b: bigint) => number | bigint>([
  [0x51, (a, b) => (a === b ? 1 : 0)],
  [0x52, (a, b) => (a !== b ? 1 : 0)],
  [0x53, (a, b) => (a < b ? 1 : 0)],
  [0x54, (a, b) => (u64(a) < u64(b) ? 1 : 0)],
  [0x55, (a, b) => (a > b ? 1 : 0)],
  [0x56, (a, b) => (u64(a) > u64(b) ? 1 : 0)],
  [0x57, (a, b) => (a <= b ? 1 : 0)],
  [0x58, (a, b) => (u64(a) <= u64(b) ? 1 : 0)],
  [0x59, (a, b) => (a >= b ? 1 : 0)],
  [0x5a, (a, b) => (u64(a) >= u64(b) ? 1 : 0)],
  [0x7c, (a, b) => s64(a + b)],
  [0x7d, (a, b) => s64(a - b)],
  [0x7e, (a, b) => s64(a * b)],
  [0x83, (a, b) => s64(a & b)],
  [0x84, (a, b) => s64(a | b)],
  [0x85, (a, b) => s64(a ^ b)],
  [0x86, (a, b) => s64(u64(a) << (u64(b) & 63n))],
  [0x87, (a, b) => s64(a >> (u64(b) & 63n))],
  [0x88, (a, b) => s64(u64(a) >> (u64(b) & 63n))],
  [0x89, (a, b) => { const s = u64(b) & 63n; const x = u64(a); return s64(((x << s) | (x >> (64n - s))) & I64_MASK); }],
  [0x8a, (a, b) => { const s = u64(b) & 63n; const x = u64(a); return s64(((x >> s) | (x << (64n - s))) & I64_MASK); }],
]);

function proveZeroGuardSpan(
  instrs: readonly DecodedInstruction[],
  ifIdx: number,
  minStartIdx: number,
  localTypes: readonly number[] | null = null
): { readonly guardStartIdx: number; readonly verdict: 0 | 1 } | null {
  function tryEval(slice: readonly DecodedInstruction[]): 0 | 1 | null {
    const symVals = [-17, 0, 1, 2, 7, 13, 0x12345678 | 0, -0x5a5a5a5a | 0];
    const inferIsI64 = !localTypes && slice.some((ins) => ins.op === 0x42 || ins.op === 0x50 || I64_BINARY.has(ins.op));
    let alwaysZero = true;
    let alwaysNonZero = true;
    for (const sVal of symVals) {
      const stack: Array<number | bigint> = [];
      for (const ins of slice) {
        if (ins.op === 0x41) {
          stack.push(typeof ins.immediate === "number" ? ins.immediate | 0 : 0);
        } else if (ins.op === 0x42) {
          stack.push(typeof ins.immediate === "bigint" ? ins.immediate : 0n);
        } else if (ins.op === 0x20 && typeof ins.immediate === "number") {
          const lt = localTypes ? localTypes[ins.immediate] : (inferIsI64 ? 0x7e : 0x7f);
          if (lt === 0x7e) {
            stack.push(s64(BigInt(sVal) + BigInt(ins.immediate) * 100003n));
          } else if (lt === 0x7f || lt === undefined) {
            stack.push((sVal + ins.immediate * 100003) | 0);
          } else {
            return null;
          }
        } else if (ins.op === 0x45) {
          if (stack.length < 1) return null;
          const a = stack.pop();
          if (typeof a !== "number") return null;
          stack.push(a === 0 ? 1 : 0);
        } else if (ins.op === 0x50) {
          if (stack.length < 1) return null;
          const a = stack.pop();
          if (typeof a !== "bigint") return null;
          stack.push(a === 0n ? 1 : 0);
        } else {
          const fn32 = I32_BINARY.get(ins.op);
          if (fn32) {
            if (stack.length < 2) return null;
            const b = stack.pop();
            const a = stack.pop();
            if (typeof a !== "number" || typeof b !== "number") return null;
            stack.push(fn32(a, b));
            continue;
          }
          const fn64 = I64_BINARY.get(ins.op);
          if (fn64) {
            if (stack.length < 2) return null;
            const b = stack.pop();
            const a = stack.pop();
            if (typeof a !== "bigint" || typeof b !== "bigint") return null;
            stack.push(fn64(a, b));
            continue;
          }
          return null;
        }
      }
      if (stack.length !== 1 || typeof stack[0] !== "number") return null;
      const top = stack[0] | 0;
      if (top !== 0) alwaysZero = false;
      if (top === 0) alwaysNonZero = false;
    }
    if (alwaysZero) return 0;
    if (alwaysNonZero) return 1;
    return null;
  }

  for (let start = ifIdx - 1; start >= Math.max(minStartIdx, ifIdx - 64); start -= 1) {
    const slice = instrs.slice(start, ifIdx);
    const verdict = tryEval(slice);
    if (verdict !== null) {
      return { guardStartIdx: start, verdict };
    }
  }
  return null;
}

function stripFlowerBlocksFromBody(
  bodyBuf: Buffer,
  strategy: WasmStrategyMode,
  paramTypes: readonly number[] | null = null
): { readonly buffer: Buffer; readonly strippedCount: number } {
  const { localsHeader, bodyLocalTypes, instrs } = parseBodyInstructions(bodyBuf);
  if (instrs.length === 0) return { buffer: bodyBuf, strippedCount: 0 };
  const localTypes = paramTypes ? paramTypes.concat(bodyLocalTypes) : null;

  const removeInstrRanges: Array<{ readonly startIdx: number; readonly endIdx: number }> = [];
  let i = 0;
  let blockDepth = 0;

  while (i < instrs.length) {
    const ins = instrs[i];
    if (!ins) break;
    if (
      ins.op === 0x04 &&
      typeof ins.immediate === "object" &&
      ins.immediate !== null &&
      "blockType" in ins.immediate &&
      ins.immediate.blockType === 0x40
    ) {
      const match = findMatchingEnd(instrs, i);
      if (match) {
        const isPrologueOrEpilogue = blockDepth === 0 && (i <= 12 || match.endIdx === instrs.length - 2);
        if (strategy === "W-1-boundary" && !isPrologueOrEpilogue) {
          blockDepth += 1;
          i += 1;
          continue;
        }
        const prevRange = removeInstrRanges[removeInstrRanges.length - 1];
        const prevFloor = prevRange ? prevRange.endIdx + 1 : 0;
        const guard = proveZeroGuardSpan(instrs, i, prevFloor, localTypes);
        if (guard && guard.verdict === 0 && match.elseIdx === -1) {
          removeInstrRanges.push({ startIdx: guard.guardStartIdx, endIdx: match.endIdx });
          i = match.endIdx + 1;
          continue;
        }
      }
    }
    if (ins.op === 0x02 || ins.op === 0x03 || ins.op === 0x04) blockDepth += 1;
    else if (ins.op === 0x0b && blockDepth > 0) blockDepth -= 1;
    i += 1;
  }

  if (removeInstrRanges.length === 0) {
    return { buffer: bodyBuf, strippedCount: 0 };
  }

  const keptByteChunks: Buffer[] = [localsHeader];
  let cursorByte = localsHeader.length;
  for (const r of removeInstrRanges) {
    const startIns = instrs[r.startIdx];
    const endIns = instrs[r.endIdx];
    if (!startIns || !endIns) continue;
    if (startIns.start > cursorByte) {
      keptByteChunks.push(bodyBuf.subarray(cursorByte, startIns.start));
    }
    cursorByte = endIns.end;
  }
  if (cursorByte < bodyBuf.length) {
    keptByteChunks.push(bodyBuf.subarray(cursorByte));
  }

  return {
    buffer: Buffer.concat(keptByteChunks),
    strippedCount: removeInstrRanges.length,
  };
}

/**
 * Unbla WebAssembly binary.
 */
export function unblaWasm(
  buffer: Buffer,
  options: WasmRecoveryOptions = {}
): BufferPassResult<WasmStats & Record<string, unknown>> & { readonly strategy: WasmStrategyMode } {
  const strategy: WasmStrategyMode = options.strategy ?? "W-2-symbolic";
  const renameHints = options.renameHints ?? {};
  if (buffer.length < 8 || buffer.readUInt32LE(0) !== 0x6d736100) {
    throw new Error("Invalid WASM magic");
  }

  const outSections: Buffer[] = [];
  const removedCustomSections: string[] = [];
  let removedDecoyExports = 0;
  let renamedExportsRecovered = 0;
  let strippedFlowerBlocks = 0;
  let totalExportsBefore = 0;
  let totalExportsAfter = 0;

  const typeParamTypes: number[][] = [];
  const funcTypeIndices: number[] = [];
  let pos = 8;
  while (pos < buffer.length) {
    const id = buffer[pos++] ?? 0;
    const lenRes = readUleb(buffer, pos);
    pos = lenRes.next;
    const payload = buffer.subarray(pos, pos + lenRes.value);
    pos += lenRes.value;

    if (id === 0) {
      const nameLen = readUleb(payload, 0);
      const secName = payload.subarray(nameLen.next, nameLen.next + nameLen.value).toString("utf8");
      if (isBlaCustomSection(secName, payload, nameLen.next + nameLen.value)) {
        removedCustomSections.push(secName);
        continue;
      }
      outSections.push(Buffer.concat([Buffer.from([0]), encodeUleb(payload.length), payload]));
      continue;
    }

    if (id === 1) {
      const countRes = readUleb(payload, 0);
      let cur = countRes.next;
      for (let i = 0; i < countRes.value; i += 1) {
        const form = payload[cur++];
        if (form !== 0x60) break;
        const pCnt = readUleb(payload, cur);
        cur = pCnt.next;
        const pTypes: number[] = [];
        for (let p = 0; p < pCnt.value; p += 1) {
          const vt = skipValType(payload, cur);
          pTypes.push(vt.valtype);
          cur = vt.next;
        }
        const rCnt = readUleb(payload, cur);
        cur = rCnt.next;
        for (let r = 0; r < rCnt.value; r += 1) cur = skipValType(payload, cur).next;
        typeParamTypes.push(pTypes);
      }
    } else if (id === 3) {
      const countRes = readUleb(payload, 0);
      let cur = countRes.next;
      for (let i = 0; i < countRes.value; i += 1) {
        const tIdx = readUleb(payload, cur);
        cur = tIdx.next;
        funcTypeIndices.push(tIdx.value);
      }
    }

    if (id === 7) {
      const countRes = readUleb(payload, 0);
      totalExportsBefore = countRes.value;
      let cur = countRes.next;
      const keptExports: Array<{ readonly name: string; readonly kind: number; readonly idx: number }> = [];
      for (let i = 0; i < countRes.value; i += 1) {
        const nLen = readUleb(payload, cur);
        cur = nLen.next;
        let name = payload.subarray(cur, cur + nLen.value).toString("utf8");
        cur += nLen.value;
        const kind = payload[cur++] ?? 0;
        const idxRes = readUleb(payload, cur);
        cur = idxRes.next;

        if (/^enclave_export_[0-9a-f]{4}_\d+_/i.test(name)) {
          removedDecoyExports += 1;
          continue;
        }
        const hinted = renameHints[name];
        if (/^ops_[0-9a-f]{4}_/.test(name) && hinted) {
          name = hinted;
          renamedExportsRecovered += 1;
        }
        keptExports.push({ name, kind, idx: idxRes.value });
      }
      totalExportsAfter = keptExports.length;
      const newExportPayload = Buffer.concat([
        encodeUleb(keptExports.length),
        ...keptExports.map((e) => Buffer.concat([encodeStr(e.name), Buffer.from([e.kind]), encodeUleb(e.idx)])),
      ]);
      outSections.push(Buffer.concat([Buffer.from([7]), encodeUleb(newExportPayload.length), newExportPayload]));
      continue;
    }

    if (id === 10) {
      const countRes = readUleb(payload, 0);
      let cur = countRes.next;
      const newBodies: Buffer[] = [];
      for (let i = 0; i < countRes.value; i += 1) {
        const bLen = readUleb(payload, cur);
        cur = bLen.next;
        const rawBody = payload.subarray(cur, cur + bLen.value);
        cur += bLen.value;
        const tIdx = funcTypeIndices[i];
        const paramTypes = tIdx !== undefined ? (typeParamTypes[tIdx] ?? null) : null;
        const res = stripFlowerBlocksFromBody(rawBody, strategy, paramTypes);
        strippedFlowerBlocks += res.strippedCount;
        newBodies.push(Buffer.concat([encodeUleb(res.buffer.length), res.buffer]));
      }
      const newCodePayload = Buffer.concat([encodeUleb(newBodies.length), ...newBodies]);
      outSections.push(Buffer.concat([Buffer.from([10]), encodeUleb(newCodePayload.length), newCodePayload]));
      continue;
    }

    outSections.push(Buffer.concat([Buffer.from([id]), encodeUleb(payload.length), payload]));
  }

  const recovered = Buffer.concat([buffer.subarray(0, 8), ...outSections]);
  return {
    strategy,
    buffer: recovered,
    stats: {
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
      removedCustomSections,
      removedDecoyExports,
      renamedExportsRecovered,
      strippedFlowerBlocks,
      totalExportsBefore,
      totalExportsAfter,
    },
  };
}
