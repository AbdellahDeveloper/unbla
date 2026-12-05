import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  hardenAndOverflowElectronFuses,
  encryptStrings,
  SeededPrng,
} from "../../bla/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const BLA_CLI = path.resolve(ROOT, "..", "bla", "dist", "cli.js");
const FIXTURES_DIR = path.join(__dirname, "fixtures");
const GEN_DIR = path.join(FIXTURES_DIR, "generated");
const HARDENED_DIR = path.join(__dirname, "work", "hardened");
const BLA_STATE_DIR = path.join(__dirname, ".tmp-bla-state");

fs.rmSync(HARDENED_DIR, { recursive: true, force: true });
fs.mkdirSync(HARDENED_DIR, { recursive: true });
fs.mkdirSync(BLA_STATE_DIR, { recursive: true });

function runBla(args, cwd = ROOT) {
  const env = {
    ...process.env,
    BLA_STATE_DIR,
  };
  return execFileSync(process.execPath, [BLA_CLI, ...args], {
    cwd,
    env,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
}

function copyFile(src, dst) {
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

async function main() {
  const report = {};

  // 1. JS app (protect files individually with fixed deterministic seed, bankrupt + self-seal + sidecar-entangle)
  const jsOutDir = path.join(HARDENED_DIR, "js-app");
  fs.mkdirSync(jsOutDir, { recursive: true });
  copyFile(path.join(FIXTURES_DIR, "js-app", "runner.mjs"), path.join(jsOutDir, "runner.mjs"));

  // Protect math-utils.mjs first, then license-core.mjs with sibling-glob pointing to hardened math-utils.mjs
  const mathIn = path.join(FIXTURES_DIR, "js-app", "math-utils.mjs");
  const mathOut = path.join(jsOutDir, "math-utils.mjs");
  runBla([
    "protect", mathIn,
    "-o", mathOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--self-seal",
    "--sidecar-entangle",
    "--json",
  ]);

  const coreIn = path.join(FIXTURES_DIR, "js-app", "license-core.mjs");
  const coreOut = path.join(jsOutDir, "license-core.mjs");
  runBla([
    "protect", coreIn,
    "-o", coreOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--self-seal",
    "--self-seal-sibling-glob", "math-utils.mjs",
    "--sidecar-entangle",
    "--json",
  ], jsOutDir);

  const cjsIn = path.join(FIXTURES_DIR, "js-app", "pricing.cjs");
  const cjsOut = path.join(jsOutDir, "pricing.cjs");
  runBla([
    "protect", cjsIn,
    "-o", cjsOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--self-seal",
    "--sidecar-entangle",
    "--json",
  ]);

  // Verify hardened JS executes correctly before unbla
  const jsExecOut = execFileSync(process.execPath, [path.join(jsOutDir, "runner.mjs")], {
    encoding: "utf8",
  }).trim();
  report.jsApp = {
    baselineBytes: {
      math: fs.statSync(mathIn).size,
      core: fs.statSync(coreIn).size,
      cjs: fs.statSync(cjsIn).size,
    },
    hardenedBytes: {
      math: fs.statSync(mathOut).size,
      core: fs.statSync(coreOut).size,
      cjs: fs.statSync(cjsOut).size,
    },
    runtimeOutput: JSON.parse(jsExecOut),
  };

  // 1b. Dedicated Stage-2 encryptStrings test target
  const stage2Dir = path.join(HARDENED_DIR, "js-stage2");
  fs.mkdirSync(stage2Dir, { recursive: true });
  copyFile(coreIn, path.join(stage2Dir, "license-core.mjs"));
  copyFile(mathIn, path.join(stage2Dir, "math-utils.mjs"));
  copyFile(cjsIn, path.join(stage2Dir, "pricing.cjs"));
  copyFile(path.join(FIXTURES_DIR, "js-app", "runner.mjs"), path.join(stage2Dir, "runner.mjs"));
  const encRes = encryptStrings({
    path: path.join(stage2Dir, "license-core.mjs"),
    seed: "unbla-s2-seed",
    dryRun: false,
    includeUrls: true,
  });
  const stage2Exec = execFileSync(process.execPath, [path.join(stage2Dir, "runner.mjs")], {
    encoding: "utf8",
  }).trim();
  report.jsStage2EncryptStrings = {
    totalEncrypted: encRes.totalEncrypted,
    fileCount: encRes.files?.length ?? 0,
    bytesAfter: fs.statSync(path.join(stage2Dir, "license-core.mjs")).size,
    runtimeOutput: JSON.parse(stage2Exec),
  };

  // 2. Electron ASAR + Fuses
  const elOutDir = path.join(HARDENED_DIR, "electron-app");
  fs.mkdirSync(elOutDir, { recursive: true });
  const asarIn = path.join(GEN_DIR, "app.asar");
  const asarOut = path.join(elOutDir, "app.asar");
  // Test maximum first? Let's test balanced/maximum/bankrupt — wait: bankrupt creates 48k header shards (>16 MiB) which intentionally breaks Electron or swells size! Let's check what protect does at maximum vs bankrupt!
  runBla([
    "protect", asarIn,
    "-o", asarOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--self-seal",
    "--sidecar-entangle",
    "--json",
  ]);
  const fuseBinIn = path.join(GEN_DIR, "electron-bin-dummy.bin");
  const fuseBinOut = path.join(elOutDir, "electron-bin-dummy.bin");
  const fuseBuf = Buffer.from(fs.readFileSync(fuseBinIn));
  const fuseRes = hardenAndOverflowElectronFuses(fuseBuf, new SeededPrng("unbla-test-seed-01"));
  const hardenedFuseOut = Buffer.concat([fuseBuf, fuseRes.decoySentinelsBuffer]);
  fs.writeFileSync(fuseBinOut, hardenedFuseOut);
  report.electron = {
    asarBaselineBytes: fs.statSync(asarIn).size,
    asarHardenedBytes: fs.statSync(asarOut).size,
    fuseBaselineBytes: fs.statSync(fuseBinIn).size,
    fuseHardenedBytes: hardenedFuseOut.length,
    fuseReport: {
      patchedInPlaceCount: fuseRes.patchedInPlaceCount,
      decoySentinelsInjected: fuseRes.decoySentinelsInjected,
    },
  };

  // 3. Go Native PE + Synthetic ELF64 ET_DYN
  const natOutDir = path.join(HARDENED_DIR, "native");
  fs.mkdirSync(natOutDir, { recursive: true });
  const goIn = path.join(GEN_DIR, "go-cli.exe");
  const goOut = path.join(natOutDir, "go-cli.exe");
  runBla([
    "protect", goIn,
    "-o", goOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--json",
  ]);
  const goHardenedRun = execFileSync(goOut, [], { encoding: "utf8" }).trim();

  const elfIn = path.join(GEN_DIR, "synth-etdyn.so");
  const elfOut = path.join(natOutDir, "synth-etdyn.so");
  runBla([
    "protect", elfIn,
    "-o", elfOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--json",
  ]);
  report.native = {
    goBaselineBytes: fs.statSync(goIn).size,
    goHardenedBytes: fs.statSync(goOut).size,
    goHardenedRun: JSON.parse(goHardenedRun),
    elfBaselineBytes: fs.statSync(elfIn).size,
    elfHardenedBytes: fs.statSync(elfOut).size,
  };

  // 4. WASM
  const wasmOutDir = path.join(HARDENED_DIR, "wasm");
  fs.mkdirSync(wasmOutDir, { recursive: true });
  const wasmIn = path.join(GEN_DIR, "compute.wasm");
  const wasmOut = path.join(wasmOutDir, "compute.wasm");
  runBla([
    "protect", wasmIn,
    "-o", wasmOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--wasm-preserve-exports", "calc_tier,mix_checksum",
    "--sidecar-entangle",
    "--json",
  ]);
  const wasmBytes = fs.readFileSync(wasmOut);
  const wasmMod = await WebAssembly.compile(wasmBytes);
  const wasmInst = await WebAssembly.instantiate(wasmMod);
  report.wasm = {
    baselineBytes: fs.statSync(wasmIn).size,
    hardenedBytes: wasmBytes.length,
    exportsAfterBla: Object.keys(wasmInst.exports).slice(0, 12),
    totalExportsAfterBla: Object.keys(wasmInst.exports).length,
    calcTierResult: wasmInst.exports.calc_tier(30, 1),
    mixChecksumResult: wasmInst.exports.mix_checksum(12, 5),
  };

  // 5. Python .py + .pyc
  const pyOutDir = path.join(HARDENED_DIR, "python");
  fs.mkdirSync(pyOutDir, { recursive: true });
  const pyIn = path.join(FIXTURES_DIR, "python", "engine.py");
  const pyOut = path.join(pyOutDir, "engine.py");
  runBla([
    "protect", pyIn,
    "-o", pyOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--weave-decoys",
    "--self-seal",
    "--sidecar-entangle",
    "--json",
  ]);
  const pyExecOut = execFileSync("python", [pyOut], { encoding: "utf8" }).trim();

  const pyc313In = path.join(GEN_DIR, "engine.cpython-313.pyc");
  const pyc313Out = path.join(pyOutDir, "engine.cpython-313.pyc");
  runBla([
    "protect", pyc313In,
    "-o", pyc313Out,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--weave-decoys",
    "--sidecar-entangle",
    "--json",
  ]);

  const pyc312In = path.join(GEN_DIR, "engine-312magic.pyc");
  const pyc312Out = path.join(pyOutDir, "engine-312magic.pyc");
  runBla([
    "protect", pyc312In,
    "-o", pyc312Out,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--weave-decoys",
    "--sidecar-entangle",
    "--json",
  ]);
  report.python = {
    pyBaselineBytes: fs.statSync(pyIn).size,
    pyHardenedBytes: fs.statSync(pyOut).size,
    pyHardenedRun: JSON.parse(pyExecOut),
    pyc313BaselineBytes: fs.statSync(pyc313In).size,
    pyc313HardenedBytes: fs.statSync(pyc313Out).size,
    pyc312BaselineBytes: fs.statSync(pyc312In).size,
    pyc312HardenedBytes: fs.statSync(pyc312Out).size,
  };

  // 6. SQLite + Models
  const dataOutDir = path.join(HARDENED_DIR, "data");
  fs.mkdirSync(dataOutDir, { recursive: true });
  const sqlIn = path.join(GEN_DIR, "store.sqlite");
  const sqlOut = path.join(dataOutDir, "store.sqlite");
  runBla([
    "protect", sqlIn,
    "-o", sqlOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--sqlite-eval-trap",
    "--sidecar-entangle",
    "--json",
  ]);

  const stIn = path.join(GEN_DIR, "weights.safetensors");
  const stOut = path.join(dataOutDir, "weights.safetensors");
  runBla([
    "protect", stIn,
    "-o", stOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--sidecar-entangle",
    "--json",
  ]);

  const ggufIn = path.join(GEN_DIR, "model.gguf");
  const ggufOut = path.join(dataOutDir, "model.gguf");
  runBla([
    "protect", ggufIn,
    "-o", ggufOut,
    "--intensity", "bankrupt",
    "--seed", "unbla-test-seed-01",
    "--sidecar-entangle",
    "--json",
  ]);
  report.data = {
    sqliteBaselineBytes: fs.statSync(sqlIn).size,
    sqliteHardenedBytes: fs.statSync(sqlOut).size,
    safetensorsBaselineBytes: fs.statSync(stIn).size,
    safetensorsHardenedBytes: fs.statSync(stOut).size,
    ggufBaselineBytes: fs.statSync(ggufIn).size,
    ggufHardenedBytes: fs.statSync(ggufOut).size,
  };

  fs.writeFileSync(path.join(HARDENED_DIR, "bla-report.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
