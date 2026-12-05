import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import vm from "node:vm";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  applyBindScope,
  generateHoneySourceMap,
  SeededPrng,
  detectArtifactFormat,
  inspectAndroidDex,
  readZipEntries,
  inspectNativeBinary,
  validateElfLayout,
  inspectErlangBeam,
  inspectEvmBytecode,
  inspectPcapCapture,
  inspectGpuPtx,
  inspectUf2Firmware,
} from "../../bla/dist/index.js";

import { detectUnblaFormat } from "../dist/core/detect.js";
import { hybridRecoverJs } from "../dist/passes/js/js-strategy-hybrid.js";
import { unblaNativeBinary } from "../dist/passes/native/native.js";
import { unblaZipOrApk, unblaDex, unblaIl2cppMetadata, unblaApplePlist } from "../dist/passes/containers/containers.js";
import {
  unblaDotnetManaged,
  unblaJvmClass,
  unblaBeam,
  unblaEvmBytecode,
  unblaPcap,
  unblaGpuPtx,
  unblaUf2Firmware,
} from "../dist/passes/bytecode-and-media/bytecode-and-media.js";
import { unblaDirectory } from "../dist/passes/project/directory.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BLA_CLI = path.resolve(ROOT, "..", "bla", "dist", "cli.js");
const FIXTURES_DIR = path.join(__dirname, "fixtures");
const EXT_GEN = path.join(FIXTURES_DIR, "generated-ext");
const GEN_DIR = path.join(FIXTURES_DIR, "generated");
const HARD_EXT = path.join(__dirname, "work", "hardened-ext");
const REC_EXT = path.join(__dirname, "work", "recovered-ext");
const BLA_STATE_DIR = path.join(__dirname, ".tmp-bla-state");

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function runBla(args, cwd = ROOT) {
  return execFileSync(process.execPath, [BLA_CLI, ...args], {
    cwd,
    env: { ...process.env, BLA_STATE_DIR },
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, ent.name);
    const d = path.join(dst, ent.name);
    if (ent.isDirectory()) copyDir(s, d);
    else fs.copyFileSync(s, d);
  }
}

async function testProjectDirectory(report) {
  const srcProj = path.join(FIXTURES_DIR, "project-dir");
  const hardProj = path.join(HARD_EXT, "project-dir");
  const recProj = path.join(REC_EXT, "project-dir");
  copyDir(srcProj, hardProj);

  // Copy compute.wasm & harden it with bankrupt + preserved public ABI
  const wasmSrc = path.join(GEN_DIR, "compute.wasm");
  const wasmHard = path.join(hardProj, "compute.wasm");
  runBla([
    "protect", wasmSrc,
    "-o", wasmHard,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--wasm-preserve-exports", "calc_tier,mix_checksum,mem",
    "--sidecar-entangle",
    "--json",
  ]);

  // Discover the exact renamed function `ops_*` export so wasm-glue.mjs genuinely maps it
  const hardMod = await WebAssembly.compile(fs.readFileSync(wasmHard));
  const opsExport = WebAssembly.Module.exports(hardMod).find(
    (e) => e.kind === "function" && /^ops_[0-9a-f]{4}_/.test(e.name)
  );
  assert(opsExport, "Expected BLA to rename non-preserved compute.wasm function export to ops_<4hex>_*");

  const gluePath = path.join(hardProj, "wasm-glue.mjs");
  const origGlue = fs.readFileSync(gluePath, "utf8").replace(/ops_[0-9a-f]{4}_[A-Za-z0-9_]+/, opsExport.name);
  fs.writeFileSync(gluePath, origGlue, "utf8");

  // Inject bind-scope.json + BLA_BIND_SCOPE_CHECK into license.cjs
  const bsRes = applyBindScope({
    directory: hardProj,
    entryPath: path.join(hardProj, "license.cjs"),
    domains: ["acme.internal", "*.acme.internal"],
    validFrom: "2026-01-01T00:00:00Z",
    validUntil: "2028-01-01T00:00:00Z",
  });
  assert.equal(bsRes.status, "ok", `applyBindScope failed: ${bsRes.error ?? ""}`);

  // Protect panel.html, license.cjs, wasm-glue.mjs in-place inside hardProj
  for (const rel of ["panel.html", "license.cjs", "wasm-glue.mjs"]) {
    runBla([
      "protect", path.join(hardProj, rel),
      "--in-place",
      "--intensity", "bankrupt",
      "--seed", "unbla-test-seed-01",
      "--self-seal",
      "--sidecar-entangle",
      "--json",
    ], hardProj);
  }

  // Add companion artifacts produced by full project pipelines
  const honeyMap = generateHoneySourceMap(
    "panel.js",
    25,
    new SeededPrng("unbla-test-seed-01"),
    []
  );
  fs.writeFileSync(path.join(hardProj, "panel.js.map"), honeyMap.jsonString, "utf8");
  fs.writeFileSync(path.join(hardProj, "app-bun.bunfs-snapshot"), Buffer.from("BUNFS_DECOY_SNAPSHOT\0"));
  fs.writeFileSync(
    path.join(hardProj, ".bla-manifest.json"),
    JSON.stringify({ schema: "bla-manifest/v1", intensity: "bankrupt", artifacts: ["panel.html", "license.cjs", "wasm-glue.mjs", "compute.wasm"] }, null, 2)
  );

  // Execute unblaDirectory with polish enabled
  const t0 = performance.now();
  const dirRes = unblaDirectory(hardProj, recProj, { polish: true });
  const elapsedMs = +(performance.now() - t0).toFixed(2);

  // Verify companion files were pruned
  for (const prunedRel of [".bla-manifest.json", "bind-scope.json", "app-bun.bunfs-snapshot", "panel.js.map"]) {
    assert(!fs.existsSync(path.join(recProj, prunedRel)), `Expected pruned companion missing in output: ${prunedRel}`);
  }

  // Verify recovered license.cjs runs cleanly without bind-scope rejection or sidecar failure
  const licenseOut = execFileSync(
    process.execPath,
    ["-e", `const m = require(${JSON.stringify(path.join(recProj, "license.cjs"))}); console.log(JSON.stringify([m.checkSeat(12), m.checkSeat(2)]));`],
    { encoding: "utf8" }
  ).trim();
  assert.deepEqual(JSON.parse(licenseOut), ["pro", "free"]);
  const recLicenseSrc = fs.readFileSync(path.join(recProj, "license.cjs"), "utf8");
  assert(!recLicenseSrc.includes("BLA_BIND_SCOPE_CHECK"), "Expected BLA_BIND_SCOPE_CHECK stripped from license.cjs");

  // Verify recovered panel.html script executes cleanly & _blaPd_* symbols were canonicalized
  const recHtml = fs.readFileSync(path.join(recProj, "panel.html"), "utf8");
  assert(!/_blaPd(?:Local)?_[0-9a-f]{10}/.test(recHtml), "Expected _blaPd_* normalized in panel.html");
  assert(recHtml.includes("panelDerive_1"), "Expected canonicalized panelDerive_1 in panel.html");
  const scriptMatch = /<script\b[^>]*>([\s\S]*?)<\/script>/i.exec(recHtml);
  assert(scriptMatch, "Expected script tag in recovered panel.html");
  const runnableInline = scriptMatch[1].replace(/\bexport\s+(?=(?:async\s+)?function\b)/g, "");
  const sandbox = { window: {} };
  vm.runInNewContext(runnableInline, sandbox);
  assert.equal(sandbox.window.__panelOut, 124, "Expected recovered panel.html script to compute window.__panelOut === 124");

  // Verify cross-module WASM ops_* name restoration & runtime parity against baseline
  const origWasmInst = (await WebAssembly.instantiate(fs.readFileSync(wasmSrc))).instance;
  const recWasmBytes = fs.readFileSync(path.join(recProj, "compute.wasm"));
  assert(WebAssembly.validate(recWasmBytes), "Recovered compute.wasm must be valid");
  const recWasmInst = (await WebAssembly.instantiate(recWasmBytes)).instance;
  const recWasmExports = Object.keys(recWasmInst.exports).sort();
  assert(recWasmExports.includes("internal_step"), `Expected internal_step restored in compute.wasm, got ${recWasmExports.join(",")}`);
  assert.equal(recWasmInst.exports.calc_tier(30, 1), origWasmInst.exports.calc_tier(30, 1));
  assert.equal(recWasmInst.exports.mix_checksum(12, 5), origWasmInst.exports.mix_checksum(12, 5));
  assert.equal(recWasmInst.exports.internal_step(5), origWasmInst.exports.internal_step(5));

  // Verify untouched file copied byte-identically
  assert.equal(
    sha256(fs.readFileSync(path.join(srcProj, "readme.txt"))),
    sha256(fs.readFileSync(path.join(recProj, "readme.txt")))
  );

  // CLI smoke check in directory mode (`dist/cli.js <hardProj> -o <cliRecProj> --polish`)
  const cliRecProj = path.join(REC_EXT, "cli-project-dir");
  const cliOutJson = execFileSync(
    process.execPath,
    [path.join(ROOT, "dist", "cli.js"), hardProj, "-o", cliRecProj, "--polish"],
    { encoding: "utf8" }
  ).trim();
  const cliParsed = JSON.parse(cliOutJson);
  assert.equal(cliParsed.manifestFound, true);
  assert.equal(cliParsed.prunedFiles.length, dirRes.prunedFiles.length);
  assert(fs.existsSync(path.join(cliRecProj, "compute.wasm")), "CLI dir mode must emit compute.wasm");

  report.projectDirectory = {
    elapsedMs,
    manifestFound: dirRes.manifestFound,
    wasmRenameHintsFound: dirRes.wasmRenameHintsFound,
    opsRenamedInHardenedWasm: opsExport.name,
    prunedFiles: dirRes.prunedFiles,
    processedCount: dirRes.processedFiles.length,
    copiedFiles: dirRes.copiedFiles,
    panelHtmlBytesBefore: fs.statSync(path.join(hardProj, "panel.html")).size,
    panelHtmlBytesAfter: fs.statSync(path.join(recProj, "panel.html")).size,
    panelWindowOut: sandbox.window.__panelOut,
    licenseBytesBefore: fs.statSync(path.join(hardProj, "license.cjs")).size,
    licenseBytesAfter: fs.statSync(path.join(recProj, "license.cjs")).size,
    licenseResult: JSON.parse(licenseOut),
    wasmExportsRecovered: recWasmExports,
  };
}

function testJs4Polish(report) {
  const jsAppDir = path.join(FIXTURES_DIR, "js-app");
  const hardAppDir = path.join(__dirname, "work", "hardened", "js-app");
  const coreHardPath = path.join(hardAppDir, "license-core.mjs");
  if (!fs.existsSync(coreHardPath)) {
    throw new Error("Missing core hardened fixture tests/work/hardened/js-app/license-core.mjs — run tests/apply-bla.mjs or tests/run-all.mjs first.");
  }

  const outDir = path.join(REC_EXT, "js4-polish");
  fs.mkdirSync(outDir, { recursive: true });
  fs.copyFileSync(path.join(jsAppDir, "runner.mjs"), path.join(outDir, "runner.mjs"));
  const expectedOut = execFileSync(process.execPath, [path.join(jsAppDir, "runner.mjs")], { encoding: "utf8" }).trim();

  const fileStats = {};
  for (const f of ["math-utils.mjs", "license-core.mjs", "pricing.cjs"]) {
    const hardSrc = fs.readFileSync(path.join(hardAppDir, f), "utf8");
    const unpolished = hybridRecoverJs(hardSrc, { filename: f, polish: false });
    const polished = hybridRecoverJs(hardSrc, { filename: f, polish: true });
    fs.writeFileSync(path.join(outDir, f), polished.code, "utf8");
    fileStats[f] = {
      hardenedBytes: Buffer.byteLength(hardSrc, "utf8"),
      js3Bytes: Buffer.byteLength(unpolished.code, "utf8"),
      js4PolishedBytes: Buffer.byteLength(polished.code, "utf8"),
      polishStats: polished.diagnostics?.polishStats ?? null,
    };
  }
  const actualOut = execFileSync(process.execPath, [path.join(outDir, "runner.mjs")], { encoding: "utf8" }).trim();
  assert.equal(actualOut, expectedOut, "JS-4 polished output must match baseline runner output");

  report.js4Polish = {
    execParity: true,
    files: fileStats,
  };
}

function protectFormatFile(name) {
  const inPath = path.join(EXT_GEN, name);
  const outPath = path.join(HARD_EXT, "formats", name);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  runBla([
    "protect", inPath,
    "-o", outPath,
    "--intensity", "bankrupt",
    "--seed", "unbla-ext-seed-01",
    "--json",
  ]);
  return { inPath, outPath };
}

function verifyExtendedFormats(report) {
  const formatsOutDir = path.join(REC_EXT, "formats");
  fs.mkdirSync(formatsOutDir, { recursive: true });
  const results = {};

  const cases = [
    {
      name: "classes.dex",
      expectedFormat: "android-dex",
      unbla: (buf) => unblaDex(buf),
      inspect: (p) => inspectAndroidDex(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.blaProtected === false && ins.validDex === true,
    },
    {
      name: "global-metadata.dat",
      expectedFormat: "il2cpp-metadata",
      unbla: (buf) => unblaIl2cppMetadata(buf),
      inspect: (p) => {
        const b = fs.readFileSync(p);
        return {
          magicHex: "0x" + b.readUInt32LE(0).toString(16),
          hasShieldMarker: b.includes("[BLA-IL2CPP-SHIELD]"),
        };
      },
      exactShaCheck: true,
      verifyClean: (ins) => ins.magicHex === "0xfab11baf" && !ins.hasShieldMarker,
    },
    {
      name: "app.apk",
      expectedFormat: "android-apk",
      unbla: (buf) => unblaZipOrApk(buf, true),
      inspect: (p, origPath) => {
        const recBuf = fs.readFileSync(p);
        const origBuf = fs.readFileSync(origPath);
        const recEntries = readZipEntries(recBuf);
        const origEntries = readZipEntries(origBuf);
        const recByName = Object.fromEntries(recEntries.map((e) => [e.name, e.data]));
        const origByName = Object.fromEntries(origEntries.map((e) => [e.name, e.data]));
        const entryShaParity = {};
        for (const k of Object.keys(origByName)) {
          entryShaParity[k] = Boolean(recByName[k]) && sha256(recByName[k]) === sha256(origByName[k]);
        }
        return {
          entryNames: recEntries.map((e) => e.name),
          entryShaParity,
          hasShieldDirs: recEntries.some((e) => e.name.startsWith("assets/bla-shield/") || e.name.includes("libbla_enclave_jni")),
        };
      },
      exactShaCheck: false,
      verifyClean: (ins) =>
        !ins.hasShieldDirs &&
        Object.values(ins.entryShaParity).length > 0 &&
        Object.values(ins.entryShaParity).every(Boolean),
    },
    {
      name: "Info.xml.plist",
      expectedFormat: "apple-plist",
      unbla: (buf) => unblaApplePlist(buf),
      inspect: (p) => {
        const parsed = execFileSync(
          "python",
          ["-c", "import plistlib,sys,json; d=plistlib.load(open(sys.argv[1],'rb')); print(json.dumps(d))", p],
          { encoding: "utf8" }
        ).trim();
        return { parsed: JSON.parse(parsed) };
      },
      exactShaCheck: false,
      verifyClean: (ins) =>
        ins.parsed?.CFBundleIdentifier === "com.acme.app" &&
        ins.parsed?.CFBundleVersion === 42 &&
        Object.keys(ins.parsed).every((k) => !k.startsWith("BLA")),
    },
    {
      name: "Info.bplist",
      expectedFormat: "apple-plist",
      unbla: (buf) => unblaApplePlist(buf),
      inspect: (p) => {
        const parsed = execFileSync(
          "python",
          ["-c", "import plistlib,sys,json; d=plistlib.load(open(sys.argv[1],'rb')); print(json.dumps(d))", p],
          { encoding: "utf8" }
        ).trim();
        return {
          magic: fs.readFileSync(p).subarray(0, 8).toString("ascii"),
          parsed: JSON.parse(parsed),
        };
      },
      exactShaCheck: false,
      verifyClean: (ins) =>
        ins.magic === "bplist00" &&
        ins.parsed?.CFBundleIdentifier === "com.acme.app" &&
        ins.parsed?.CFBundleVersion === 42 &&
        Object.keys(ins.parsed).every((k) => !k.startsWith("BLA")),
    },
    {
      name: "app-clr.exe",
      expectedFormat: "dotnet-managed",
      unbla: (buf) => unblaDotnetManaged(buf),
      inspect: (p) => {
        const b = fs.readFileSync(p);
        return {
          blaDetector: detectArtifactFormat(p),
          hasPinvokeDecoy: b.includes("enclave_pinvoke_unseal_ring0_slot_"),
        };
      },
      exactShaCheck: true,
      verifyClean: (ins) => ins.blaDetector === "dotnet-managed" && !ins.hasPinvokeDecoy,
    },
    {
      name: "synth-elf32.so",
      expectedFormat: "native",
      unbla: (buf) => unblaNativeBinary(buf),
      inspect: (p) => {
        const buf = fs.readFileSync(p);
        validateElfLayout(buf);
        return inspectNativeBinary(buf);
      },
      exactShaCheck: false,
      verifyClean: (ins) => ins.format === "native-elf" && ins.bits === 32 && ins.blaProtected === false && !ins.elfMappedSectionInjected,
    },
    {
      name: "synth-macho",
      expectedFormat: "native",
      unbla: (buf) => unblaNativeBinary(buf),
      inspect: (p) => inspectNativeBinary(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.format === "native-macho" && ins.blaProtected === false,
    },
    {
      name: "Sample.class",
      expectedFormat: "jvm-class",
      unbla: (buf) => unblaJvmClass(buf),
      inspect: (p) => {
        const b = fs.readFileSync(p);
        return {
          blaDetector: detectArtifactFormat(p),
          cpCount: b.readUInt16BE(8),
          hasBlaDelegation: b.includes("BlaEnclaveDelegation"),
        };
      },
      exactShaCheck: true,
      verifyClean: (ins) => ins.blaDetector === "jvm-class" && ins.cpCount === 3 && !ins.hasBlaDelegation,
    },
    {
      name: "sample.beam",
      expectedFormat: "erlang-beam",
      unbla: (buf) => unblaBeam(buf),
      inspect: (p) => inspectErlangBeam(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.validMagic === true && ins.blaProtected === false,
    },
    {
      name: "contract.evm",
      expectedFormat: "evm-bytecode",
      unbla: (buf) => unblaEvmBytecode(buf),
      inspect: (p) => inspectEvmBytecode(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.blaProtected === false && !ins.hasSolidityMetadata,
    },
    {
      name: "capture.pcap",
      expectedFormat: "pcap-capture",
      unbla: (buf) => unblaPcap(buf),
      inspect: (p) => inspectPcapCapture(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.validMagic === true && ins.exactFraming === true && ins.blaProtected === false,
    },
    {
      name: "kernel.ptx",
      expectedFormat: "gpu-ptx",
      unbla: (buf) => {
        const res = unblaGpuPtx(buf.toString("utf8"));
        return { buffer: Buffer.from(res.text, "utf8"), stats: res.stats };
      },
      inspect: (p) => inspectGpuPtx(fs.readFileSync(p, "utf8")),
      exactShaCheck: true,
      verifyClean: (ins) => ins.looksLikePtx === true && ins.blaProtected === false && ins.decoyEntryCount === 0,
    },
    {
      name: "firmware.uf2",
      expectedFormat: "firmware-uf2",
      unbla: (buf) => unblaUf2Firmware(buf),
      inspect: (p) => inspectUf2Firmware(fs.readFileSync(p)),
      exactShaCheck: true,
      verifyClean: (ins) => ins.validMagic === true && ins.blaProtected === false && ins.decoyBlockCount === 0,
    },
  ];

  for (const c of cases) {
    const { inPath, outPath } = protectFormatFile(c.name);
    const origBuf = fs.readFileSync(inPath);
    const hardBuf = fs.readFileSync(outPath);
    const detected = detectUnblaFormat(outPath, hardBuf);
    assert.equal(detected, c.expectedFormat, `detectUnblaFormat mismatch for ${c.name}: got ${detected}`);

    const t0 = performance.now();
    const res = c.unbla(hardBuf);
    const elapsedMs = +(performance.now() - t0).toFixed(2);
    const recPath = path.join(formatsOutDir, c.name);
    fs.writeFileSync(recPath, res.buffer);

    const inspectOut = c.inspect(recPath, inPath);
    const exactShaMatch = sha256(origBuf) === sha256(res.buffer);
    const cleanOk = c.verifyClean(inspectOut);
    assert(cleanOk, `Verification failed for ${c.name}: ${JSON.stringify(inspectOut)}`);
    if (c.exactShaCheck) {
      assert(exactShaMatch, `Expected byte-identical SHA-256 recovery for ${c.name} (${origBuf.length} vs ${res.buffer.length} B)`);
    }

    results[c.name] = {
      detectedFormat: detected,
      baselineBytes: origBuf.length,
      hardenedBytes: hardBuf.length,
      recoveredBytes: res.buffer.length,
      elapsedMs,
      exactShaMatch,
      cleanOk,
      stats: res.stats ?? null,
      inspect: inspectOut,
    };
  }

  report.extendedFormats = results;
}

async function main() {
  fs.rmSync(HARD_EXT, { recursive: true, force: true });
  fs.rmSync(REC_EXT, { recursive: true, force: true });
  fs.mkdirSync(HARD_EXT, { recursive: true });
  fs.mkdirSync(REC_EXT, { recursive: true });
  fs.mkdirSync(BLA_STATE_DIR, { recursive: true });

  const report = {};
  await testProjectDirectory(report);
  testJs4Polish(report);
  verifyExtendedFormats(report);

  const outJson = path.join(__dirname, "work", "recovered", "unbla-extended-results.json");
  fs.mkdirSync(path.dirname(outJson), { recursive: true });
  fs.writeFileSync(outJson, JSON.stringify(report, null, 2));
  console.log("Extended suite passed all assertions. Report written to:", outJson);
  console.log(JSON.stringify({
    projectDirectory: {
      manifestFound: report.projectDirectory.manifestFound,
      wasmRenameHintsFound: report.projectDirectory.wasmRenameHintsFound,
      prunedCount: report.projectDirectory.prunedFiles.length,
      wasmExportsRecovered: report.projectDirectory.wasmExportsRecovered,
      panelWindowOut: report.projectDirectory.panelWindowOut,
      licenseResult: report.projectDirectory.licenseResult,
    },
    js4Polish: report.js4Polish,
    extendedFormatSummary: Object.fromEntries(
      Object.entries(report.extendedFormats).map(([k, v]) => [
        k,
        {
          baselineBytes: v.baselineBytes,
          hardenedBytes: v.hardenedBytes,
          recoveredBytes: v.recoveredBytes,
          exactShaMatch: v.exactShaMatch,
          cleanOk: v.cleanOk,
        },
      ])
    ),
  }, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
