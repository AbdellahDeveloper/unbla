#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import type { BufferPassResult, JsRecoverFn, UnblaFormat } from "./core/types.js";
import {
  detectUnblaFormat,
  detectBlaTarget,
  formatDetectionReportText,
  staticRecoverJs,
  hybridRecoverJs,
  naiveStripJs,
  unblaHtmlBundle,
  unblaAsar,
  unblaElectronFuses,
  stripNativeEofTrailer,
  unblaNativeBinary,
  unblaWasm,
  unblaPythonSource,
  unblaPythonPyc,
  unblaSqliteFile,
  unblaSafetensors,
  unblaGguf,
  unblaZipOrApk,
  unblaDex,
  unblaIl2cppMetadata,
  unblaApplePlist,
  unblaDotnetManaged,
  unblaJvmClass,
  unblaBeam,
  unblaEvmBytecode,
  unblaPcap,
  unblaGpuPtx,
  unblaUf2Firmware,
  unblaDirectory,
  isStructuralHoneySourceMap,
  preserveSelfHashesInJs,
  sha256Hex,
} from "./index.js";

interface CliArgs {
  _: string[];
  exclude: string[];
  output?: string;
  strategy?: string;
  fusePolicy?: string;
  pruneHeaders?: boolean;
  polish?: boolean;
  preserveSelfHashes?: boolean;
  hashManifest?: string;
  detect?: boolean;
  json?: boolean;
  help?: boolean;
}

const JS_STRATEGIES = new Map<string, JsRecoverFn>([
  ["naive", naiveStripJs],
  ["static", staticRecoverJs],
]);

type BufferPassFn = (buf: Buffer) => BufferPassResult<Record<string, unknown>>;

const BUFFER_PASSES = new Map<string, BufferPassFn>([
  ["dotnet-managed", unblaDotnetManaged],
  ["safetensors", unblaSafetensors],
  ["gguf", unblaGguf],
  ["android-dex", unblaDex],
  ["il2cpp-metadata", unblaIl2cppMetadata],
  ["apple-plist", unblaApplePlist],
  ["jvm-class", unblaJvmClass],
  ["erlang-beam", unblaBeam],
  ["evm-bytecode", unblaEvmBytecode],
  ["pcap-capture", unblaPcap],
  ["firmware-uf2", unblaUf2Firmware],
]);

function parseArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = { _: [], exclude: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === undefined) continue;
    switch (a) {
      case "-o":
      case "--output":
        args.output = argv[++i];
        break;
      case "--strategy":
        args.strategy = argv[++i];
        break;
      case "--fuse-policy":
        args.fusePolicy = argv[++i];
        break;
      case "--exclude": {
        const pat = argv[++i];
        if (pat !== undefined) args.exclude.push(pat);
        break;
      }
      case "--prune-headers":
        args.pruneHeaders = true;
        break;
      case "--polish":
        args.polish = true;
        break;
      case "--preserve-self-hashes":
        args.preserveSelfHashes = true;
        break;
      case "--hash-manifest":
        args.hashManifest = argv[++i];
        break;
      case "--detect":
        args.detect = true;
        break;
      case "--json":
        args.json = true;
        break;
      case "-h":
      case "--help":
        args.help = true;
        break;
      default:
        args._.push(a);
        break;
    }
  }
  return args;
}

function printReport(report: unknown): void {
  console.log(JSON.stringify(report, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v), 2));
}

function writeBufferResult(
  outputPath: string,
  format: string,
  res: BufferPassResult<Record<string, unknown>>
): { readonly format: string; readonly stats: Record<string, unknown>; readonly outputPath: string } {
  fs.writeFileSync(outputPath, res.buffer);
  return { format, stats: res.stats, outputPath };
}

function recoverSingleFile(
  fmt: UnblaFormat,
  inputPath: string,
  outputPath: string,
  buf: Buffer,
  args: CliArgs
): Record<string, unknown> {
  switch (fmt) {
    case "js": {
      const fn = (args.strategy ? JS_STRATEGIES.get(args.strategy) : undefined) ?? hybridRecoverJs;
      const res = fn(buf.toString("utf8"), { filename: inputPath, polish: args.polish === true });
      let outCode = res.code;
      let selfHashesPreserved = 0;
      if (args.preserveSelfHashes === true) {
        const name = path.basename(inputPath);
        const modSet = outCode !== buf.toString("utf8") ? new Set([name]) : new Set<string>();
        const folded = preserveSelfHashesInJs(outCode, name, new Map([[name, buf]]), modSet);
        outCode = folded.code;
        selfHashesPreserved = folded.preservedCount;
      }
      const outBuf = Buffer.from(outCode, "utf8");
      fs.writeFileSync(outputPath, outBuf);
      if (args.hashManifest) {
        const absManifest = path.resolve(args.hashManifest);
        fs.mkdirSync(path.dirname(absManifest), { recursive: true });
        fs.writeFileSync(
          absManifest,
          JSON.stringify(
            {
              inputPath,
              outputPath,
              preserveSelfHashes: args.preserveSelfHashes === true,
              selfHashesPreserved,
              files: [
                {
                  path: path.basename(inputPath),
                  format: "js",
                  modified: sha256Hex(buf) !== sha256Hex(outBuf),
                  bytesBefore: buf.length,
                  bytesAfter: outBuf.length,
                  beforeSha256: sha256Hex(buf),
                  afterSha256: sha256Hex(outBuf),
                },
              ],
            },
            null,
            2
          )
        );
      }
      return {
        format: "js",
        strategy: res.strategy,
        diagnostics: res.diagnostics,
        ...(args.preserveSelfHashes ? { selfHashesPreserved } : {}),
        outputPath,
      };
    }
    case "html-bundle": {
      const res = unblaHtmlBundle(buf.toString("utf8"), {
        strategy: args.strategy,
        polish: args.polish === true,
      });
      fs.writeFileSync(outputPath, res.html, "utf8");
      return { format: fmt, stats: res.stats, outputPath };
    }
    case "sourcemap": {
      const honey = isStructuralHoneySourceMap(buf.toString("utf8"));
      if (!honey) fs.writeFileSync(outputPath, buf);
      return { format: fmt, honeyPruned: honey, outputPath: honey ? null : outputPath };
    }
    case "asar": {
      const jsFn = args.strategy === "static" ? staticRecoverJs : hybridRecoverJs;
      const res = unblaAsar(buf, jsFn, {
        polish: args.polish === true,
        preserveSelfHashes: args.preserveSelfHashes === true,
      });
      if (args.hashManifest) {
        const absManifest = path.resolve(args.hashManifest);
        fs.mkdirSync(path.dirname(absManifest), { recursive: true });
        fs.writeFileSync(absManifest, JSON.stringify({ inputPath, outputPath, ...res.stats }, null, 2));
      }
      return writeBufferResult(outputPath, "asar", res);
    }
    case "fuses": {
      const res = unblaElectronFuses(buf, { resetRealPolicy: args.fusePolicy ?? null });
      fs.writeFileSync(outputPath, res.buffer);
      return {
        format: "fuses",
        decoyCount: res.decoyCount,
        realCount: res.realCount,
        limitation: res.limitation,
        outputPath,
      };
    }
    case "native": {
      const res = args.strategy === "eof" ? stripNativeEofTrailer(buf) : unblaNativeBinary(buf);
      fs.writeFileSync(outputPath, res.buffer);
      return {
        format: "format" in res ? res.format : "native",
        strategy: res.strategy,
        stats: res.stats,
        outputPath,
      };
    }
    case "wasm": {
      const res = unblaWasm(buf, {
        strategy: args.strategy === "boundary" ? "W-1-boundary" : "W-2-symbolic",
      });
      fs.writeFileSync(outputPath, res.buffer);
      return { format: "wasm", strategy: res.strategy, stats: res.stats, outputPath };
    }
    case "python": {
      const res = unblaPythonSource(
        inputPath,
        args.strategy === "naive" ? "Py-1-naive" : "Py-2-ast-dataflow"
      );
      fs.writeFileSync(outputPath, res.code, "utf8");
      return { format: "python", strategy: res.strategy, diagnostics: res.diagnostics, outputPath };
    }
    case "pyc":
      return { format: "pyc", stats: unblaPythonPyc(inputPath, outputPath), outputPath };
    case "sqlite":
      return { format: "sqlite", stats: unblaSqliteFile(inputPath, outputPath), outputPath };
    case "android-apk":
    case "archive-zip": {
      const res = unblaZipOrApk(buf, fmt === "android-apk");
      return writeBufferResult(outputPath, res.format, res);
    }
    case "gpu-ptx": {
      const res = unblaGpuPtx(buf.toString("utf8"));
      fs.writeFileSync(outputPath, res.text, "utf8");
      return { format: fmt, stats: res.stats, outputPath };
    }
    default: {
      const bufferPass = BUFFER_PASSES.get(fmt);
      if (!bufferPass) {
        throw new Error(`Unsupported or unrecognized format for ${inputPath}`);
      }
      const res = bufferPass(buf);
      return writeBufferResult(outputPath, res.format ?? fmt, res);
    }
  }
}

function main(): void {
  const args = parseArgs(process.argv.slice(2));
  const targetArg = args._[0];
  if (args.help || !targetArg) {
    console.log(
      "Usage: unbla <input-file-or-dir> [-o <output-path>] [--detect] [--json] [--strategy naive|static|hybrid|eof|boundary|symbolic] [--polish] [--preserve-self-hashes] [--prune-headers] [--hash-manifest <path>] [--exclude <glob>] [--fuse-policy <01..>]"
    );
    process.exit(0);
  }

  const inputPath = path.resolve(targetArg);
  if (args.detect === true) {
    const report = detectBlaTarget(inputPath, { exclude: args.exclude });
    if (args.json === true) {
      printReport(report);
    } else {
      console.log(formatDetectionReportText(report));
    }
    return;
  }

  const stat = fs.statSync(inputPath);
  if (stat.isDirectory()) {
    const outDir = path.resolve(args.output ?? `${inputPath}.unbla`);
    const report = unblaDirectory(inputPath, outDir, {
      strategy: args.strategy,
      polish: args.polish === true,
      preserveSelfHashes: args.preserveSelfHashes === true,
      pruneHeaders: args.pruneHeaders === true,
      hashManifestPath: args.hashManifest ?? null,
      exclude: args.exclude,
    });
    printReport(report);
    return;
  }

  const outputPath = path.resolve(args.output ?? `${inputPath}.unbla${path.extname(inputPath)}`);
  const buf = fs.readFileSync(inputPath);
  const fmt = detectUnblaFormat(inputPath, buf);
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });

  printReport(recoverSingleFile(fmt, inputPath, outputPath, buf, args));
}

main();
