import fs from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { GgufResult, SafetensorsResult, SqliteRecoveryStats } from "../../core/types.js";

const BLA_SQLITE_HONEY_TABLES = [
  "keyHierarchy",
  "attestationLedger",
  "sessionLeases",
  "enclave_key_hierarchy",
  "tpm2_attestation_ledger",
  "zero_trust_session_leases",
  "canary_transport_redaction",
  "system_diagnostic_log",
];
const BLA_SQLITE_HONEY_VIEWS = ["bla_sidecar_v1", "v_enclave_active_topology"];

/**
 * Unbla SQLite database: drops BLA honey tables, views, and eval-trap views/columns,
 * then runs VACUUM and `PRAGMA integrity_check`.
 */
export function unblaSqliteFile(inputPath: string, outputPath: string): SqliteRecoveryStats {
  fs.copyFileSync(inputPath, outputPath);
  const db = new DatabaseSync(outputPath);

  const entries = db
    .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
    .all() as Array<{ type: string; name: string; sql: string | null }>;

  const dropped: Array<{ readonly type: "table" | "view"; readonly name: string }> = [];
  const viewNamesToDrop = new Set<string>(BLA_SQLITE_HONEY_VIEWS);
  const tableNamesToDrop = new Set<string>(BLA_SQLITE_HONEY_TABLES);

  for (const row of entries) {
    const sql = String(row.sql || "");
    if (
      /enclave_unseal_payload|ENCLAVE_SEALED:|bla\.sidecar\.v1|bla_sidecar/i.test(sql) ||
      /enclave|attestation|decoy|^canary_|system_diagnostic/i.test(row.name)
    ) {
      if (row.type === "view") viewNamesToDrop.add(row.name);
      if (row.type === "table") tableNamesToDrop.add(row.name);
    }
  }

  for (const viewName of viewNamesToDrop) {
    const escaped = viewName.replace(/"/g, '""');
    db.exec(`DROP VIEW IF EXISTS "${escaped}"`);
    dropped.push({ type: "view", name: viewName });
  }
  for (const tblName of tableNamesToDrop) {
    const escaped = tblName.replace(/"/g, '""');
    db.exec(`DROP TABLE IF EXISTS "${escaped}"`);
    dropped.push({ type: "table", name: tblName });
  }

  db.exec("VACUUM");
  const integrity = db.prepare("PRAGMA integrity_check").get() as Record<string, unknown> | undefined;
  const remaining = db
    .prepare("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
    .all() as Array<{ readonly type: string; readonly name: string }>;
  db.close();

  return {
    dropped,
    integrityCheck: integrity?.integrity_check ?? Object.values(integrity ?? {})[0],
    remainingSchema: remaining,
    bytesBefore: fs.statSync(inputPath).size,
    bytesAfter: fs.statSync(outputPath).size,
  };
}

/**
 * Unbla Safetensors model file while keeping tensor payloads byte-for-byte intact.
 */
export function unblaSafetensors(buffer: Buffer): SafetensorsResult {
  if (buffer.length < 10) {
    throw new Error("Invalid Safetensors buffer");
  }
  const headerLen = Number(buffer.readBigUInt64LE(0));
  const rawJson = buffer.subarray(8, 8 + headerLen).toString("utf8");
  const header = JSON.parse(rawJson) as Record<string, unknown>;
  const dataBlob = buffer.subarray(8 + headerLen);

  const removedMetadataKeys: string[] = [];
  const removedTensorProps: string[] = [];

  const meta = header.__metadata__;
  if (meta && typeof meta === "object" && !Array.isArray(meta)) {
    const cleanMeta: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(meta as Record<string, unknown>)) {
      if (/^(enclave\.|bla\.)/i.test(k)) {
        removedMetadataKeys.push(k);
      } else {
        cleanMeta[k] = v;
      }
    }
    if (Object.keys(cleanMeta).length > 0) {
      header.__metadata__ = cleanMeta;
    } else {
      delete header.__metadata__;
    }
  }

  for (const [tensorName, desc] of Object.entries(header)) {
    if (tensorName === "__metadata__" || !desc || typeof desc !== "object" || Array.isArray(desc)) continue;
    const descRec = desc as Record<string, unknown>;
    for (const k of Object.keys(descRec)) {
      if (/^enclave_/i.test(k) || !["dtype", "shape", "data_offsets"].includes(k)) {
        removedTensorProps.push(`${tensorName}.${k}`);
        delete descRec[k];
      }
    }
  }

  const cleanJson = JSON.stringify(header);
  let jsonBytes = Buffer.from(cleanJson, "utf8");
  const padLen = (8 - (jsonBytes.length % 8)) % 8;
  if (padLen > 0) {
    jsonBytes = Buffer.concat([jsonBytes, Buffer.alloc(padLen, 0x20)]);
  }
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64LE(BigInt(jsonBytes.length), 0);

  const recovered = Buffer.concat([lenBuf, jsonBytes, dataBlob]);
  return {
    buffer: recovered,
    tensorDataRegion: dataBlob,
    stats: {
      removedMetadataKeys,
      removedTensorProps,
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
    },
  };
}

const GGUF_MAGIC = 0x46554747;
const GGUF_VAL_SIZES: Readonly<Record<number, number>> = {
  0: 1,
  1: 1,
  2: 2,
  3: 2,
  4: 4,
  5: 4,
  6: 4,
  7: 1,
  10: 8,
  11: 8,
  12: 8,
};

function readGgufStr(buf: Buffer, off: number): { readonly value: string; readonly raw: Buffer; readonly next: number } {
  const len = Number(buf.readBigUInt64LE(off));
  return {
    value: buf.subarray(off + 8, off + 8 + len).toString("utf8"),
    raw: Buffer.from(buf.subarray(off, off + 8 + len)),
    next: off + 8 + len,
  };
}

function skipGgufVal(buf: Buffer, off: number, type: number): number {
  if (type === 8) {
    const len = Number(buf.readBigUInt64LE(off));
    return off + 8 + len;
  }
  if (type === 9) {
    const elemType = buf.readUInt32LE(off);
    const count = Number(buf.readBigUInt64LE(off + 4));
    let cur = off + 12;
    for (let i = 0; i < count; i += 1) {
      cur = skipGgufVal(buf, cur, elemType);
    }
    return cur;
  }
  const fixed = GGUF_VAL_SIZES[type];
  if (!fixed) throw new Error(`Unsupported GGUF value type: ${type}`);
  return off + fixed;
}

function encodeGgufStrBuf(str: string): Buffer {
  const b = Buffer.from(str, "utf8");
  const out = Buffer.alloc(8 + b.length);
  out.writeBigUInt64LE(BigInt(b.length), 0);
  b.copy(out, 8);
  return out;
}

/**
 * Unbla GGUF model file while preserving tensors byte-for-byte with proper alignment.
 */
export function unblaGguf(buffer: Buffer): GgufResult {
  if (buffer.length < 24 || buffer.readUInt32LE(0) !== GGUF_MAGIC) {
    throw new Error("Invalid GGUF buffer");
  }
  const version = buffer.readUInt32LE(4);
  const tensorCount = Number(buffer.readBigUInt64LE(8));
  const kvCount = Number(buffer.readBigUInt64LE(16));

  let off = 24;
  let alignment = 32;
  const keptKvs: Array<{ readonly key: string; readonly valueType: number; readonly rawValue: Buffer }> = [];
  const removedKeys: string[] = [];

  for (let i = 0; i < kvCount; i += 1) {
    const keyRes = readGgufStr(buffer, off);
    off = keyRes.next;
    const valueType = buffer.readUInt32LE(off);
    off += 4;
    const valEnd = skipGgufVal(buffer, off, valueType);
    const rawValue = Buffer.from(buffer.subarray(off, valEnd));
    off = valEnd;

    if (keyRes.value === "general.alignment" && valueType === 4) {
      alignment = rawValue.readUInt32LE(0);
    }

    if (/^(enclave\.|bla\.)/i.test(keyRes.value)) {
      removedKeys.push(keyRes.value);
      continue;
    }

    if (keyRes.value === "general.description" && valueType === 8) {
      const desc = rawValue.subarray(8).toString("utf8");
      if (/^\[BLA-MODEL-SHIELD\]/i.test(desc)) {
        removedKeys.push("general.description([BLA-MODEL-SHIELD])");
        continue;
      }
    }

    keptKvs.push({ key: keyRes.value, valueType, rawValue });
  }

  const tensorDescStart = off;
  for (let i = 0; i < tensorCount; i += 1) {
    const nameRes = readGgufStr(buffer, off);
    off = nameRes.next;
    const ndims = buffer.readUInt32LE(off);
    off += 4 + ndims * 8 + 4 + 8;
  }
  const tensorDescBytes = Buffer.from(buffer.subarray(tensorDescStart, off));
  const origDataStart = Math.ceil(off / alignment) * alignment;
  const tensorDataBlob = buffer.subarray(origDataStart);

  const chunks: Buffer[] = [];
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(GGUF_MAGIC, 0);
  hdr.writeUInt32LE(version, 4);
  hdr.writeBigUInt64LE(BigInt(tensorCount), 8);
  hdr.writeBigUInt64LE(BigInt(keptKvs.length), 16);
  chunks.push(hdr);

  for (const kv of keptKvs) {
    chunks.push(encodeGgufStrBuf(kv.key));
    const tBuf = Buffer.alloc(4);
    tBuf.writeUInt32LE(kv.valueType, 0);
    chunks.push(tBuf);
    chunks.push(kv.rawValue);
  }
  chunks.push(tensorDescBytes);

  const preAlignLen = chunks.reduce((acc, c) => acc + c.length, 0);
  const newDataStart = Math.ceil(preAlignLen / alignment) * alignment;
  if (newDataStart > preAlignLen) {
    chunks.push(Buffer.alloc(newDataStart - preAlignLen, 0));
  }
  chunks.push(tensorDataBlob);

  const recovered = Buffer.concat(chunks);
  return {
    buffer: recovered,
    tensorDataRegion: tensorDataBlob,
    stats: {
      removedKeys,
      kvBefore: kvCount,
      kvAfter: keptKvs.length,
      bytesBefore: buffer.length,
      bytesAfter: recovered.length,
    },
  };
}
