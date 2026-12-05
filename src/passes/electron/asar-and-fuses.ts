import crypto from "node:crypto";
import type {
  AsarFileEntry,
  AsarIntegrityBlock,
  AsarRecoveryOptions,
  AsarRecoveryStats,
  AsarTreeNode,
  AsarUnpackedResult,
  BufferPassResult,
  ElectronFuseBlock,
  ElectronFusesOptions,
  ElectronFusesResult,
  FileHashRecord,
  JsRecoverFn,
} from "../../core/types.js";
import { sha256Hex, preserveSelfHashesInJs } from "../js/self-hash.js";

const ASAR_SHIELD_DIR_PREFIXES = ["enclave/shards/", "enclave-shards/", "enclave/", ".bla/"];
const ASAR_SHIELD_FILES = new Set([
  ".bla/sidecar.v1.json",
  ".bla-sidecar.v1.json",
  ".bla-manifest.json",
  "enclave/hardware-tee-bridge.js",
]);
const STANDARD_SOURCEMAP_SCHEMES = new Set([
  "http",
  "https",
  "file",
  "webpack",
  "webpack-internal",
  "vite",
  "ng",
  "src",
]);
const ELECTRON_FUSE_SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");
const KNOWN_V1_FUSE_NAMES = [
  "RunAsNode",
  "EnableCookieEncryption",
  "EnableNodeOptionsEnvironmentVariable",
  "EnableNodeCliInspectArguments",
  "EnableEmbeddedAsarIntegrityValidation",
  "OnlyLoadAppFromAsar",
  "LoadBrowserProcessSpecificV8Snapshot",
  "GrantFileProtocolExtraPrivileges",
];

type MutableAsarTreeNode = {
  files?: Record<string, MutableAsarTreeNode>;
  size?: number;
  offset?: string;
  unpacked?: boolean;
  executable?: boolean;
  link?: string;
  integrity?: AsarIntegrityBlock;
};

/**
 * Unpack an Electron ASAR buffer using Chromium Pickle framing.
 */
export function unpackAsar(buffer: Buffer): AsarUnpackedResult {
  if (buffer.length < 16 || buffer.readUInt32LE(0) !== 4) {
    throw new Error("Invalid ASAR Pickle header magic");
  }
  const headerSize = buffer.readUInt32LE(4);
  const jsonStringSize = buffer.readUInt32LE(12);
  const payloadBase = 8 + headerSize;
  const jsonRaw = buffer.subarray(16, 16 + jsonStringSize).toString("utf8");
  const root = JSON.parse(jsonRaw) as AsarTreeNode;

  const files: AsarFileEntry[] = [];
  function walk(node: AsarTreeNode, prefix: string): void {
    if (!node || typeof node !== "object" || !node.files) return;
    for (const [name, child] of Object.entries(node.files)) {
      const relPath = prefix ? `${prefix}/${name}` : name;
      if (child.files) {
        walk(child, relPath);
      } else if (typeof child.link === "string") {
        files.push({
          relativePath: relPath,
          content: Buffer.alloc(0),
          link: child.link,
        });
      } else {
        const size = Number(child.size ?? 0);
        const offset = child.offset !== undefined ? Number(child.offset) : 0;
        const unpacked = Boolean(child.unpacked);
        const content =
          !unpacked && size > 0
            ? Buffer.from(buffer.subarray(payloadBase + offset, payloadBase + offset + size))
            : Buffer.alloc(0);
        files.push({
          relativePath: relPath,
          content,
          size,
          ...(unpacked ? { unpacked: true } : {}),
          ...(child.executable ? { executable: true } : {}),
          integrity: child.integrity,
        });
      }
    }
  }
  walk(root, "");
  return { root, files, headerSize, payloadBase };
}

function computeAsarIntegrity(content: Buffer): AsarIntegrityBlock {
  const blockSize = 4 * 1024 * 1024;
  const hash = crypto.createHash("sha256").update(content).digest("hex");
  const blocks: string[] = [];
  if (content.length === 0) {
    blocks.push(hash);
  } else {
    for (let i = 0; i < content.length; i += blockSize) {
      const slice = content.subarray(i, Math.min(content.length, i + blockSize));
      blocks.push(crypto.createHash("sha256").update(slice).digest("hex"));
    }
  }
  return { algorithm: "SHA256", hash, blockSize, blocks };
}

/**
 * Pack files into a canonical Electron ASAR buffer with recomputed SHA-256 integrity.
 */
export function packAsar(files: readonly AsarFileEntry[]): Buffer {
  const root: { files: Record<string, MutableAsarTreeNode> } = { files: {} };
  const payloadChunks: Buffer[] = [];
  let offset = 0;

  const sorted = [...files].sort((a, b) => a.relativePath.localeCompare(b.relativePath));
  for (const file of sorted) {
    const parts = file.relativePath.replace(/^\/+/, "").split("/").filter(Boolean);
    let cur: { files: Record<string, MutableAsarTreeNode> } = root;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const part = parts[i];
      if (!part) continue;
      let nextNode = cur.files[part];
      if (!nextNode) {
        nextNode = { files: {} };
        cur.files[part] = nextNode;
      } else if (!nextNode.files) {
        nextNode.files = {};
      }
      cur = nextNode as { files: Record<string, MutableAsarTreeNode> };
    }
    const leaf = parts[parts.length - 1];
    if (!leaf) continue;
    if (typeof file.link === "string") {
      cur.files[leaf] = { link: file.link };
      continue;
    }
    if (file.unpacked) {
      cur.files[leaf] = {
        size: file.size ?? file.content.length,
        unpacked: true,
        ...(file.executable ? { executable: true } : {}),
        ...(file.integrity ? { integrity: file.integrity } : {}),
      };
      continue;
    }
    cur.files[leaf] = {
      offset: String(offset),
      size: file.content.length,
      ...(file.executable ? { executable: true } : {}),
      integrity: computeAsarIntegrity(file.content),
    };
    payloadChunks.push(file.content);
    offset += file.content.length;
  }

  const jsonBytes = Buffer.from(JSON.stringify(root), "utf8");
  const alignedJson = Math.ceil(jsonBytes.length / 4) * 4;
  const innerPickleSize = alignedJson + 4;
  const headerSize = innerPickleSize + 4;
  const hdr = Buffer.alloc(8 + headerSize, 0);
  hdr.writeUInt32LE(4, 0);
  hdr.writeUInt32LE(headerSize, 4);
  hdr.writeUInt32LE(innerPickleSize, 8);
  hdr.writeUInt32LE(jsonBytes.length, 12);
  jsonBytes.copy(hdr, 16);
  return Buffer.concat([hdr, ...payloadChunks]);
}

/**
 * Structural detector for BLA's polymorphic Honey SourceMap v3 payloads.
 */
export function isStructuralHoneySourceMap(rawText: string): boolean {
  let obj: unknown;
  try {
    obj = JSON.parse(rawText);
  } catch {
    return false;
  }
  if (!obj || typeof obj !== "object") return false;
  const rec = obj as Record<string, unknown>;
  if (rec.version !== 3) return false;
  const schemeMatch =
    typeof rec.sourceRoot === "string"
      ? /^([a-z][a-z0-9+.-]*):\/\//i.exec(rec.sourceRoot)
      : null;
  const scheme = schemeMatch?.[1];
  const customScheme = scheme ? !STANDARD_SOURCEMAP_SCHEMES.has(scheme.toLowerCase()) : false;
  const degenerateMappings =
    typeof rec.mappings === "string" && /^AAAA(?:;AA[AC]A)*$/.test(rec.mappings);
  const manySyntheticSources =
    Array.isArray(rec.sources) &&
    rec.sources.length >= 3 &&
    Array.isArray(rec.sourcesContent) &&
    rec.sourcesContent.length >= 3;
  return Boolean(degenerateMappings && (customScheme || manySyntheticSources));
}

/**
 * Recover clean Electron ASAR archive.
 */
export function unblaAsar(
  buffer: Buffer,
  unblaJsFn: JsRecoverFn | null = null,
  options: AsarRecoveryOptions = {}
): BufferPassResult<AsarRecoveryStats & Record<string, unknown>> {
  const unpacked = unpackAsar(buffer);
  const kept: AsarFileEntry[] = [];
  const pruned: Array<{ readonly path: string; readonly reason: string }> = [];
  const memberStats: Array<{
    path: string;
    bytesBefore: number;
    bytesAfter: number;
    selfHashesPreserved?: number;
    diagnostics?: ReturnType<JsRecoverFn>["diagnostics"];
  }> = [];
  const preCleanFiles = new Map<string, Buffer>();
  const modifiedSet = new Set<string>();
  const fileHashes: FileHashRecord[] = [];
  const jsEntries: Array<{ path: string; keptIdx: number; statIdx: number; hashIdx: number }> = [];

  for (const file of unpacked.files) {
    const p = file.relativePath.replace(/^\/+/, "");
    preCleanFiles.set(p, file.content);
  }

  for (const file of unpacked.files) {
    const p = file.relativePath.replace(/^\/+/, "");
    if (
      ASAR_SHIELD_FILES.has(p) ||
      ASAR_SHIELD_DIR_PREFIXES.some((prefix) => p.startsWith(prefix))
    ) {
      pruned.push({ path: p, reason: "bla-asar-artifact" });
      continue;
    }

    if (p.endsWith(".map")) {
      const txt = file.content.toString("utf8");
      if (isStructuralHoneySourceMap(txt)) {
        pruned.push({ path: p, reason: "honey-sourcemap" });
        continue;
      }
    }

    if (/\.(cjs|mjs|js)$/i.test(p) && unblaJsFn) {
      const originalCode = file.content.toString("utf8");
      const result = unblaJsFn(originalCode, { filename: p, polish: options.polish === true });
      const outBuf = Buffer.from(result.code, "utf8");
      const beforeSha256 = sha256Hex(file.content);
      const afterSha256 = sha256Hex(outBuf);
      const modified = beforeSha256 !== afterSha256 || file.content.length !== outBuf.length;
      if (modified) modifiedSet.add(p);

      const keptIdx = kept.length;
      kept.push({ ...file, content: outBuf });
      const statIdx = memberStats.length;
      memberStats.push({
        path: p,
        bytesBefore: file.content.length,
        bytesAfter: outBuf.length,
        diagnostics: result.diagnostics,
      });
      const hashIdx = fileHashes.length;
      fileHashes.push({
        path: p,
        modified,
        bytesBefore: file.content.length,
        bytesAfter: outBuf.length,
        beforeSha256,
        afterSha256,
      });
      jsEntries.push({ path: p, keptIdx, statIdx, hashIdx });
      continue;
    }

    kept.push(file);
  }

  let selfHashesPreserved = 0;
  if (options.preserveSelfHashes === true && modifiedSet.size > 0) {
    for (const item of jsEntries) {
      const keptEntry = kept[item.keptIdx];
      const memberStat = memberStats[item.statIdx];
      const fileHash = fileHashes[item.hashIdx];
      if (!keptEntry || !memberStat || !fileHash) continue;
      const currentCode = keptEntry.content.toString("utf8");
      const folded = preserveSelfHashesInJs(currentCode, item.path, preCleanFiles, modifiedSet);
      if (folded.preservedCount > 0) {
        const outBuf = Buffer.from(folded.code, "utf8");
        keptEntry.content = outBuf;
        memberStat.bytesAfter = outBuf.length;
        memberStat.selfHashesPreserved = folded.preservedCount;
        fileHash.bytesAfter = outBuf.length;
        fileHash.afterSha256 = sha256Hex(outBuf);
        selfHashesPreserved += folded.preservedCount;
      }
    }
  }

  const repacked = packAsar(kept);
  return {
    buffer: repacked,
    stats: {
      totalFilesBefore: unpacked.files.length,
      keptFilesAfter: kept.length,
      prunedCount: pruned.length,
      prunedSample: pruned.slice(0, 15),
      bytesBefore: buffer.length,
      bytesAfter: repacked.length,
      selfHashesPreserved,
      memberStats,
      fileHashes,
    },
  };
}

/**
 * Inspect and sanitize Electron V1 Fuses (distinguishing real fuse wire from 0x39 decoy sentinel blocks).
 */
export function unblaElectronFuses(
  buffer: Buffer,
  options: ElectronFusesOptions = {}
): ElectronFusesResult {
  const out = Buffer.from(buffer);
  const resetRealPolicy = options.resetRealPolicy ?? null;
  const stripDecoySentinels = options.stripDecoySentinels ?? true;

  const blocks: ElectronFuseBlock[] = [];
  let searchFrom = 0;
  while (searchFrom <= out.length - 36) {
    const idx = out.indexOf(ELECTRON_FUSE_SENTINEL, searchFrom);
    if (idx === -1) break;
    const version = out[idx + 32] ?? 0;
    const count = out[idx + 33] ?? 0;
    const rawSlice = out.subarray(idx + 34, Math.min(out.length, idx + 34 + count));
    const hasDecoy0x39 = rawSlice.includes(0x39);
    const allValidV1Chars =
      rawSlice.length === count &&
      [...rawSlice].every((b) => b === 0x30 || b === 0x31 || b === 0x72);

    const isDecoy = hasDecoy0x39 || !allValidV1Chars;
    const fuseDetails: Record<string, string> = {};
    for (let i = 0; i < count; i += 1) {
      const name = KNOWN_V1_FUSE_NAMES[i] ?? `Fuse_${i}`;
      const ch = String.fromCharCode(rawSlice[i] ?? 0x3f);
      fuseDetails[name] = ch === "1" ? "ENABLED" : ch === "0" ? "DISABLED" : `RAW(${ch})`;
    }

    blocks.push({
      offset: idx,
      version,
      count,
      kind: isDecoy ? "bla-decoy-sentinel" : "real-fuse-wire",
      rawAscii: rawSlice.toString("ascii"),
      fuseDetails,
    });

    if (isDecoy && stripDecoySentinels) {
      out.fill(0x00, idx, Math.min(out.length, idx + 34 + count));
    } else if (!isDecoy && typeof resetRealPolicy === "string" && resetRealPolicy.length === count) {
      Buffer.from(resetRealPolicy, "ascii").copy(out, idx + 34);
    }

    searchFrom = idx + ELECTRON_FUSE_SENTINEL.length;
  }

  return {
    buffer: out,
    blocks,
    decoyCount: blocks.filter((b) => b.kind === "bla-decoy-sentinel").length,
    realCount: blocks.filter((b) => b.kind === "real-fuse-wire").length,
    limitation:
      "Authentic fuse policy was overwritten in-place by BLA; original bits are unrecoverable without external policy/backup.",
  };
}
