import fs from "node:fs";
import path from "node:path";
import type { DirectoryRecoveryOptions, FileHashRecord, JsRecoverFn } from "../../core/types.js";
import { detectUnblaFormat } from "../../core/detect.js";
import { staticRecoverJs } from "../js/js-strategy-static.js";
import { hybridRecoverJs } from "../js/js-strategy-hybrid.js";
import { isStructuralHoneySourceMap, unblaAsar, unblaElectronFuses } from "../electron/asar-and-fuses.js";
import { unblaNativeBinary } from "../native/native.js";
import { unblaWasm } from "../wasm/wasm.js";
import { unblaPythonSource, unblaPythonPyc } from "../python/python.js";
import { unblaSqliteFile, unblaSafetensors, unblaGguf } from "../data/data-formats.js";
import { unblaHtmlBundle, extractWasmExportHintsFromJs } from "../js/html-and-config.js";
import { unblaZipOrApk, unblaDex, unblaIl2cppMetadata, unblaApplePlist } from "../containers/containers.js";
import {
  unblaDotnetManaged,
  unblaJvmClass,
  unblaBeam,
  unblaEvmBytecode,
  unblaPcap,
  unblaGpuPtx,
  unblaUf2Firmware,
} from "../bytecode-and-media/bytecode-and-media.js";
import { sha256Hex, preserveSelfHashesInJs } from "../js/self-hash.js";

const SKIP_DIRS = new Set([".bla-hardened", ".tmp-bla-state", "node_modules", ".git", ".hg", ".svn"]);
const BLA_META_FILES = new Set([
  ".bla-manifest.json",
  ".bla-sidecar.v1.json",
  "bind-scope.json",
  "bla-harden-summary.json",
  "integrity-coverage.json",
]);

function isBlaCompileTimeHeader(baseName: string, buf: Buffer): boolean {
  if (baseName !== "bla_shield.h" && baseName !== "bla_shield.rs" && baseName !== "bla_shield.go") {
    return false;
  }
  const text = buf.toString("utf8");
  if (baseName === "bla_shield.h") return text.includes("BLA_SHIELD_H") && text.includes("enclave_tarpit_fn_");
  if (baseName === "bla_shield.rs") return text.includes("BLA_RUSTC_OVERFLOW_TABLE") && text.includes("enclave_tarpit_");
  return text.includes("EnclaveManifests") && text.includes("EnclaveTarpit");
}

function compileExcludeMatchers(patterns: readonly string[] | undefined): RegExp[] {
  if (!Array.isArray(patterns) || patterns.length === 0) return [];
  return patterns
    .filter((p): p is string => typeof p === "string" && p.length > 0)
    .map((pat) => {
      const norm = pat.replace(/\\/g, "/").replace(/^\/+/, "");
      const reStr = norm
        .replace(/[.+^${}()|[\]\\]/g, "\\$&")
        .replace(/\*\*/g, "__DOUBLESTAR__")
        .replace(/\*/g, "[^/]*")
        .replace(/\?/g, "[^/]")
        .replace(/__DOUBLESTAR__/g, ".*");
      return new RegExp(`^(?:${reStr})(?:/|$)`);
    });
}

function walkFiles(rootDir: string, relBase = ""): string[] {
  const results: string[] = [];
  for (const ent of fs.readdirSync(path.join(rootDir, relBase), { withFileTypes: true })) {
    const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
    if (ent.isDirectory()) {
      if (SKIP_DIRS.has(ent.name)) continue;
      results.push(...walkFiles(rootDir, rel));
    } else if (ent.isFile()) {
      results.push(rel);
    }
  }
  return results;
}

export interface DirectoryProcessedEntry {
  path: string;
  format: string;
  bytesBefore: number;
  bytesAfter: number;
  selfHashesPreserved?: number;
  [key: string]: unknown;
}

export interface DirectoryRecoveryResult {
  readonly inputDir: string;
  readonly outputDir: string;
  readonly manifestFound: boolean;
  readonly wasmRenameHintsFound: number;
  readonly selfHashesPreserved: number;
  readonly prunedFiles: Array<{ readonly path: string; readonly reason: string }>;
  readonly processedFiles: DirectoryProcessedEntry[];
  readonly copiedFiles: string[];
  readonly fileHashes: FileHashRecord[];
}

/**
 * Unbla an entire directory / workspace recursively.
 */
export function unblaDirectory(
  inputDir: string,
  outputDir: string,
  options: DirectoryRecoveryOptions = {}
): DirectoryRecoveryResult {
  const absIn = path.resolve(inputDir);
  const absOut = path.resolve(outputDir);
  fs.mkdirSync(absOut, { recursive: true });

  const excludeMatchers = compileExcludeMatchers(options.exclude);
  const allRel = walkFiles(absIn).filter((r) => !excludeMatchers.some((re) => re.test(r.replace(/\\/g, "/"))));
  const prunedFiles: Array<{ readonly path: string; readonly reason: string }> = [];
  const processedFiles: DirectoryProcessedEntry[] = [];
  const copiedFiles: string[] = [];
  let manifestData: unknown = null;

  const manifestRel = allRel.find((r) => path.posix.basename(r) === ".bla-manifest.json");
  if (manifestRel) {
    try {
      manifestData = JSON.parse(fs.readFileSync(path.join(absIn, manifestRel), "utf8"));
    } catch {
      manifestData = { parseError: true };
    }
  }

  const wasmRenameHints: Record<string, string> = { ...(options.renameHints ?? {}) };
  for (const rel of allRel) {
    if (/\.(?:[cm]?js|tsx?)$/i.test(rel) && !/^enclave\//i.test(rel)) {
      try {
        const src = fs.readFileSync(path.join(absIn, rel), "utf8");
        Object.assign(wasmRenameHints, extractWasmExportHintsFromJs(src, rel));
      } catch {
        // non-fatal glue parse skip
      }
    }
  }

  const jsRecover: JsRecoverFn = options.strategy === "static" ? staticRecoverJs : hybridRecoverJs;
  const panelDeriveMap = new Map<string, string>();
  const preCleanFiles = new Map<string, Buffer>();
  const modifiedSet = new Set<string>();
  const fileHashes: FileHashRecord[] = [];
  const recoveredJsEntries: Array<{ readonly rel: string; readonly fullOut: string; readonly entryIdx: number; readonly hashIdx: number }> = [];

  const recordOutputHash = (rel: string, fmt: string, beforeBuf: Buffer, outPathOrBuf: string | Buffer): number => {
    const afterBuf = Buffer.isBuffer(outPathOrBuf) ? outPathOrBuf : fs.readFileSync(outPathOrBuf);
    const beforeSha256 = sha256Hex(beforeBuf);
    const afterSha256 = sha256Hex(afterBuf);
    const modified = beforeSha256 !== afterSha256 || beforeBuf.length !== afterBuf.length;
    const normRel = rel.replace(/\\/g, "/");
    if (modified) modifiedSet.add(normRel);
    const hashIdx = fileHashes.length;
    fileHashes.push({
      path: normRel,
      format: fmt,
      modified,
      bytesBefore: beforeBuf.length,
      bytesAfter: afterBuf.length,
      beforeSha256,
      afterSha256,
    });
    return hashIdx;
  };

  interface DeferredEntry {
    readonly rel: string;
    readonly fullIn: string;
    readonly fullOut: string;
    readonly buf: Buffer;
    readonly fmt: ReturnType<typeof detectUnblaFormat>;
  }
  const deferredEntries: DeferredEntry[] = [];

  for (const rel of allRel) {
    const base = path.posix.basename(rel);
    const fullIn = path.join(absIn, rel);
    const fullOut = path.join(absOut, rel);

    if (
      BLA_META_FILES.has(base) ||
      rel === ".bla/sidecar.v1.json" ||
      rel === "lib/arm64-v8a/libbla_enclave_jni.so" ||
      base.endsWith(".bunfs-snapshot") ||
      /^(?:enclave\/(?:hardware-tee-bridge\.js|shards\/)|enclave-shards\/|assets\/(?:bla-shield|enclave)\/)/i.test(rel)
    ) {
      prunedFiles.push({ path: rel, reason: "bla-companion-or-shard" });
      continue;
    }

    const buf = fs.readFileSync(fullIn);
    if (options.pruneHeaders === true && isBlaCompileTimeHeader(base, buf)) {
      prunedFiles.push({ path: rel, reason: "bla-compile-header" });
      continue;
    }
    const normRel = rel.replace(/\\/g, "/");
    preCleanFiles.set(normRel, buf);
    const fmt = detectUnblaFormat(fullIn, buf);

    if (fmt === "sourcemap") {
      if (isStructuralHoneySourceMap(buf.toString("utf8"))) {
        prunedFiles.push({ path: rel, reason: "honey-sourcemap" });
        continue;
      }
      fs.mkdirSync(path.dirname(fullOut), { recursive: true });
      fs.writeFileSync(fullOut, buf);
      copiedFiles.push(rel);
      continue;
    }

    if (fmt === "js") {
      fs.mkdirSync(path.dirname(fullOut), { recursive: true });
      const resUnpolished = jsRecover(buf.toString("utf8"), { filename: rel, polish: false, panelDeriveMap });
      try {
        Object.assign(wasmRenameHints, extractWasmExportHintsFromJs(resUnpolished.code, rel));
      } catch {
        // non-fatal glue parse skip
      }
      let outJs = resUnpolished.code;
      if (options.polish === true) {
        outJs = jsRecover(buf.toString("utf8"), { filename: rel, polish: true, panelDeriveMap }).code;
      }
      const outBuf = Buffer.from(outJs, "utf8");
      fs.writeFileSync(fullOut, outBuf);
      const entryIdx = processedFiles.length;
      processedFiles.push({
        path: rel,
        format: fmt,
        strategy: resUnpolished.strategy,
        bytesBefore: buf.length,
        bytesAfter: outBuf.length,
      });
      const hashIdx = recordOutputHash(rel, fmt, buf, outBuf);
      recoveredJsEntries.push({ rel: normRel, fullOut, entryIdx, hashIdx });
    } else if (fmt === "html-bundle") {
      fs.mkdirSync(path.dirname(fullOut), { recursive: true });
      const res = unblaHtmlBundle(buf.toString("utf8"), {
        strategy: options.strategy,
        polish: options.polish === true,
        panelDeriveMap,
      });
      const outBuf = Buffer.from(res.html, "utf8");
      fs.writeFileSync(fullOut, outBuf);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, outBuf);
    } else {
      deferredEntries.push({ rel, fullIn, fullOut, buf, fmt });
    }
  }

  for (const { rel, fullIn, fullOut, buf, fmt } of deferredEntries) {
    fs.mkdirSync(path.dirname(fullOut), { recursive: true });
    if (fmt === "asar") {
      const res = unblaAsar(buf, jsRecover, { preserveSelfHashes: options.preserveSelfHashes === true });
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, bytesBefore: buf.length, bytesAfter: res.buffer.length });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "wasm") {
      const res = unblaWasm(buf, { strategy: "W-2-symbolic", renameHints: wasmRenameHints });
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "native") {
      const res = unblaNativeBinary(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: res.format, bytesBefore: buf.length, bytesAfter: res.buffer.length });
      recordOutputHash(rel, res.format, buf, res.buffer);
    } else if (fmt === "dotnet-managed") {
      const res = unblaDotnetManaged(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "python") {
      const res = unblaPythonSource(fullIn, "Py-2-ast-dataflow");
      const outBuf = Buffer.from(res.code, "utf8");
      fs.writeFileSync(fullOut, outBuf);
      processedFiles.push({ path: rel, format: fmt, bytesBefore: buf.length, bytesAfter: outBuf.length });
      recordOutputHash(rel, fmt, buf, outBuf);
    } else if (fmt === "pyc") {
      const stats = unblaPythonPyc(fullIn, fullOut);
      processedFiles.push({ path: rel, format: fmt, ...stats });
      recordOutputHash(rel, fmt, buf, fullOut);
    } else if (fmt === "sqlite") {
      const stats = unblaSqliteFile(fullIn, fullOut);
      processedFiles.push({ path: rel, format: fmt, ...stats });
      recordOutputHash(rel, fmt, buf, fullOut);
    } else if (fmt === "safetensors") {
      const res = unblaSafetensors(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, bytesBefore: buf.length, bytesAfter: res.buffer.length });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "gguf") {
      const res = unblaGguf(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, bytesBefore: buf.length, bytesAfter: res.buffer.length });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "android-apk" || fmt === "archive-zip") {
      const res = unblaZipOrApk(buf, fmt === "android-apk");
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "android-dex") {
      const res = unblaDex(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "il2cpp-metadata") {
      const res = unblaIl2cppMetadata(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "apple-plist") {
      const res = unblaApplePlist(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: res.format, ...res.stats });
      recordOutputHash(rel, res.format, buf, res.buffer);
    } else if (fmt === "jvm-class") {
      const res = unblaJvmClass(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "erlang-beam") {
      const res = unblaBeam(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "evm-bytecode") {
      const res = unblaEvmBytecode(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "pcap-capture") {
      const res = unblaPcap(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "gpu-ptx") {
      const res = unblaGpuPtx(buf.toString("utf8"));
      const outBuf = Buffer.from(res.text, "utf8");
      fs.writeFileSync(fullOut, outBuf);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, outBuf);
    } else if (fmt === "firmware-uf2") {
      const res = unblaUf2Firmware(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({ path: rel, format: fmt, ...res.stats });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else if (fmt === "fuses") {
      const res = unblaElectronFuses(buf);
      fs.writeFileSync(fullOut, res.buffer);
      processedFiles.push({
        path: rel,
        format: fmt,
        bytesBefore: buf.length,
        bytesAfter: res.buffer.length,
        decoyCount: res.decoyCount,
        realCount: res.realCount,
      });
      recordOutputHash(rel, fmt, buf, res.buffer);
    } else {
      if (options.pruneHeaders === true && /\.(?:c|cc|cpp|h|hpp|rs)$/i.test(rel)) {
        const src = buf.toString("utf8");
        const stripped = src
          .replace(/^[ \t]*#[ \t]*include[ \t]*["<](?:\.\.?\/)*bla_shield\.h[">][ \t]*\r?\n?/gm, "")
          .replace(/^[ \t]*(?:pub[ \t]+)?mod[ \t]+bla_shield[ \t]*;[ \t]*\r?\n?/gm, "");
        if (stripped !== src) {
          const outBuf = Buffer.from(stripped, "utf8");
          fs.writeFileSync(fullOut, outBuf);
          processedFiles.push({
            path: rel,
            format: "source-header-ref-clean",
            bytesBefore: buf.length,
            bytesAfter: outBuf.length,
          });
          recordOutputHash(rel, "source-header-ref-clean", buf, outBuf);
          continue;
        }
      }
      fs.writeFileSync(fullOut, buf);
      copiedFiles.push(rel);
    }
  }

  let selfHashesPreserved = 0;
  if (options.preserveSelfHashes === true && modifiedSet.size > 0) {
    for (const item of recoveredJsEntries) {
      const entry = processedFiles[item.entryIdx];
      const fileHash = fileHashes[item.hashIdx];
      if (!entry || !fileHash) continue;
      const currentCode = fs.readFileSync(item.fullOut, "utf8");
      const folded = preserveSelfHashesInJs(currentCode, item.rel, preCleanFiles, modifiedSet);
      if (folded.preservedCount > 0) {
        const outBuf = Buffer.from(folded.code, "utf8");
        fs.writeFileSync(item.fullOut, outBuf);
        entry.bytesAfter = outBuf.length;
        entry.selfHashesPreserved = folded.preservedCount;
        fileHash.bytesAfter = outBuf.length;
        fileHash.afterSha256 = sha256Hex(outBuf);
        selfHashesPreserved += folded.preservedCount;
      }
    }
  }

  if (options.hashManifestPath) {
    const absManifest = path.resolve(options.hashManifestPath);
    fs.mkdirSync(path.dirname(absManifest), { recursive: true });
    fs.writeFileSync(
      absManifest,
      JSON.stringify(
        {
          inputDir: absIn,
          outputDir: absOut,
          preserveSelfHashes: options.preserveSelfHashes === true,
          selfHashesPreserved,
          files: fileHashes,
        },
        null,
        2
      )
    );
  }

  return {
    inputDir: absIn,
    outputDir: absOut,
    manifestFound: Boolean(manifestData),
    wasmRenameHintsFound: Object.keys(wasmRenameHints).length,
    selfHashesPreserved,
    prunedFiles,
    processedFiles,
    copiedFiles,
    fileHashes,
  };
}
