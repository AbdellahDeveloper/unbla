import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import { naiveStripJs } from "../dist/passes/js/js-strategy-naive.js";
import { staticRecoverJs } from "../dist/passes/js/js-strategy-static.js";
import { hybridRecoverJs } from "../dist/passes/js/js-strategy-hybrid.js";
import { unpackAsar, unblaAsar, unblaElectronFuses } from "../dist/passes/electron/asar-and-fuses.js";
import { stripNativeEofTrailer, unblaNativeBinary } from "../dist/passes/native/native.js";
import { unblaWasm } from "../dist/passes/wasm/wasm.js";
import { unblaPythonSource, unblaPythonPyc } from "../dist/passes/python/python.js";
import { unblaSqliteFile, unblaSafetensors, unblaGguf } from "../dist/passes/data/data-formats.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, "fixtures");
const GEN_DIR = path.join(FIXTURES_DIR, "generated");
const HARDENED_DIR = path.join(__dirname, "work", "hardened");
const RECOVERED_DIR = path.join(__dirname, "work", "recovered");

fs.rmSync(RECOVERED_DIR, { recursive: true, force: true });
fs.mkdirSync(RECOVERED_DIR, { recursive: true });

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function tryExecNode(entryPath) {
  try {
    const out = execFileSync(process.execPath, [entryPath], { encoding: "utf8", timeout: 10000 }).trim();
    return { ok: true, parsed: JSON.parse(out) };
  } catch (err) {
    return { ok: false, error: (err.stderr || err.message || "").split("\n").slice(0, 5).join(" | ") };
  }
}

async function runJsComparison() {
  const results = {};
  const strategies = [
    ["JS-1-naive", naiveStripJs],
    ["JS-2-pure-static", staticRecoverJs],
    ["JS-3-hybrid-vm", hybridRecoverJs],
  ];

  const baselineRunnerOut = tryExecNode(path.join(FIXTURES_DIR, "js-app", "runner.mjs"));
  const expectedJson = JSON.stringify(baselineRunnerOut.parsed);

  for (const [name, fn] of strategies) {
    const outDir = path.join(RECOVERED_DIR, name);
    fs.mkdirSync(outDir, { recursive: true });
    fs.copyFileSync(path.join(FIXTURES_DIR, "js-app", "runner.mjs"), path.join(outDir, "runner.mjs"));

    const fileStats = {};
    for (const file of ["math-utils.mjs", "license-core.mjs", "pricing.cjs"]) {
      const hardPath = path.join(HARDENED_DIR, "js-app", file);
      const origPath = path.join(FIXTURES_DIR, "js-app", file);
      const hardSrc = fs.readFileSync(hardPath, "utf8");
      const t0 = performance.now();
      const res = fn(hardSrc, { filename: file });
      const elapsedMs = +(performance.now() - t0).toFixed(2);
      fs.writeFileSync(path.join(outDir, file), res.code, "utf8");
      fileStats[file] = {
        origBytes: fs.statSync(origPath).size,
        hardenedBytes: Buffer.byteLength(hardSrc, "utf8"),
        recoveredBytes: Buffer.byteLength(res.code, "utf8"),
        elapsedMs,
        diagnostics: res.diagnostics,
      };
    }

    const execRes = tryExecNode(path.join(outDir, "runner.mjs"));
    const matchesBaseline = execRes.ok && JSON.stringify(execRes.parsed) === expectedJson;

    // Also test Stage-2 encryptStrings recovery
    const stage2Hard = fs.readFileSync(path.join(HARDENED_DIR, "js-stage2", "license-core.mjs"), "utf8");
    const stage2DirOut = path.join(RECOVERED_DIR, `${name}-stage2`);
    fs.mkdirSync(stage2DirOut, { recursive: true });
    fs.copyFileSync(path.join(FIXTURES_DIR, "js-app", "math-utils.mjs"), path.join(stage2DirOut, "math-utils.mjs"));
    fs.copyFileSync(path.join(FIXTURES_DIR, "js-app", "pricing.cjs"), path.join(stage2DirOut, "pricing.cjs"));
    fs.copyFileSync(path.join(FIXTURES_DIR, "js-app", "runner.mjs"), path.join(stage2DirOut, "runner.mjs"));
    const s2Res = fn(stage2Hard, { filename: "license-core.mjs" });
    fs.writeFileSync(path.join(stage2DirOut, "license-core.mjs"), s2Res.code, "utf8");
    const s2Exec = tryExecNode(path.join(stage2DirOut, "runner.mjs"));

    results[name] = {
      execOk: execRes.ok,
      matchesBaseline,
      execError: execRes.error ?? null,
      files: fileStats,
      stage2: {
        hardenedBytes: Buffer.byteLength(stage2Hard, "utf8"),
        recoveredBytes: Buffer.byteLength(s2Res.code, "utf8"),
        execOk: s2Exec.ok && JSON.stringify(s2Exec.parsed) === expectedJson,
        urlPlaintextRecovered: s2Res.code.includes("https://billing.acme.internal/v2/entitlements"),
        diagnostics: s2Res.diagnostics,
      },
    };
  }
  return results;
}

async function runElectronTests() {
  const outDir = path.join(RECOVERED_DIR, "electron");
  fs.mkdirSync(outDir, { recursive: true });

  const asarOrig = unpackAsar(fs.readFileSync(path.join(GEN_DIR, "app.asar")));
  const asarHardBuf = fs.readFileSync(path.join(HARDENED_DIR, "electron-app", "app.asar"));
  const unblaRes = unblaAsar(asarHardBuf, hybridRecoverJs);
  const asarRecPath = path.join(outDir, "app.asar");
  fs.writeFileSync(asarRecPath, unblaRes.buffer);
  const asarRecUnpacked = unpackAsar(unblaRes.buffer);

  // Verify unpacked main/preload work cleanly in Node!
  const unpackedVerifyDir = path.join(outDir, "unpacked");
  fs.mkdirSync(unpackedVerifyDir, { recursive: true });
  for (const f of asarRecUnpacked.files) {
    const dest = path.join(unpackedVerifyDir, f.relativePath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, f.content);
  }
  const elRuntimeOk = (() => {
    try {
      const checkOut = execFileSync(
        process.execPath,
        [
          "--input-type=commonjs",
          "-e",
          `const { handleAppReady } = require("./main.cjs"); console.log(JSON.stringify(handleAppReady("boot", "acme")));`,
        ],
        { cwd: unpackedVerifyDir, encoding: "utf8" }
      ).trim();
      return { ok: true, output: JSON.parse(checkOut) };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  })();

  const fuseHard = fs.readFileSync(path.join(HARDENED_DIR, "electron-app", "electron-bin-dummy.bin"));
  const fuseOrig = fs.readFileSync(path.join(GEN_DIR, "electron-bin-dummy.bin"));
  const fuseUnblaKeep = unblaElectronFuses(fuseHard, { stripDecoySentinels: true });
  const fuseUnblaDevReset = unblaElectronFuses(fuseHard, { stripDecoySentinels: true, resetRealPolicy: "001100" });
  fs.writeFileSync(path.join(outDir, "electron-bin-keep.bin"), fuseUnblaKeep.buffer);
  fs.writeFileSync(path.join(outDir, "electron-bin-reset.bin"), fuseUnblaDevReset.buffer);

  return {
    asar: {
      origFilePaths: asarOrig.files.map((f) => f.relativePath),
      recoveredFilePaths: asarRecUnpacked.files.map((f) => f.relativePath),
      stats: unblaRes.stats,
      runtimeCheck: elRuntimeOk,
    },
    fuses: {
      origBytes: fuseOrig.length,
      hardenedBytes: fuseHard.length,
      decoyCountFound: fuseUnblaKeep.decoyCount,
      realCountFound: fuseUnblaKeep.realCount,
      realFusesAfterBla: fuseUnblaKeep.blocks.find((b) => b.kind === "real-fuse-wire")?.rawAscii,
      realFusesAfterExplicitReset: fuseUnblaDevReset.blocks.find((b) => b.kind === "real-fuse-wire")?.rawAscii,
      limitation: fuseUnblaKeep.limitation,
    },
  };
}

async function runNativeTests() {
  const outDir = path.join(RECOVERED_DIR, "native");
  fs.mkdirSync(outDir, { recursive: true });

  const goOrig = fs.readFileSync(path.join(GEN_DIR, "go-cli.exe"));
  const goHard = fs.readFileSync(path.join(HARDENED_DIR, "native", "go-cli.exe"));
  const goN1 = stripNativeEofTrailer(goHard);
  const goN2 = unblaNativeBinary(goHard);
  const goRecPath = path.join(outDir, "go-cli-N2.exe");
  fs.writeFileSync(goRecPath, goN2.buffer);
  const goExecOut = JSON.parse(execFileSync(goRecPath, [], { encoding: "utf8" }).trim());
  const goOrigOut = JSON.parse(execFileSync(path.join(GEN_DIR, "go-cli.exe"), [], { encoding: "utf8" }).trim());

  const elfOrig = fs.readFileSync(path.join(GEN_DIR, "synth-etdyn.so"));
  const elfHard = fs.readFileSync(path.join(HARDENED_DIR, "native", "synth-etdyn.so"));
  const elfN1 = stripNativeEofTrailer(elfHard);
  const elfN2 = unblaNativeBinary(elfHard);
  fs.writeFileSync(path.join(outDir, "synth-etdyn-N2.so"), elfN2.buffer);

  // Also check BLA's own validateElf64Layout against recovered synth-etdyn-N2.so!
  const { validateElf64Layout } = await import("../../bla/dist/index.js");
  let elfValid = false;
  let elfValInfo = null;
  try {
    elfValInfo = validateElf64Layout(elfN2.buffer);
    elfValid = true;
  } catch (e) {
    elfValInfo = e.message;
  }

  return {
    goPe: {
      origBytes: goOrig.length,
      hardenedBytes: goHard.length,
      n1Stats: goN1.stats,
      n2Stats: goN2.stats,
      exactByteSha256MatchOrig: sha256(goN2.buffer) === sha256(goOrig),
      execMatchesOrig: JSON.stringify(goExecOut) === JSON.stringify(goOrigOut),
    },
    elf64: {
      origBytes: elfOrig.length,
      hardenedBytes: elfHard.length,
      n1Stats: elfN1.stats,
      n2Stats: elfN2.stats,
      exactByteSha256MatchOrig: sha256(elfN2.buffer) === sha256(elfOrig),
      validateElf64LayoutOk: elfValid,
      elfValInfo,
    },
  };
}

async function runWasmTests() {
  const outDir = path.join(RECOVERED_DIR, "wasm");
  fs.mkdirSync(outDir, { recursive: true });
  const origBuf = fs.readFileSync(path.join(GEN_DIR, "compute.wasm"));
  const hardBuf = fs.readFileSync(path.join(HARDENED_DIR, "wasm", "compute.wasm"));
  const origInst = (await WebAssembly.instantiate(origBuf)).instance;

  const out = {};
  for (const strat of ["W-1-boundary", "W-2-symbolic"]) {
    const res = unblaWasm(hardBuf, { strategy: strat });
    const recPath = path.join(outDir, `compute-${strat}.wasm`);
    fs.writeFileSync(recPath, res.buffer);
    const valid = WebAssembly.validate(res.buffer);
    const inst = valid ? (await WebAssembly.instantiate(res.buffer)).instance : null;
    const parity =
      inst &&
      inst.exports.calc_tier(30, 1) === origInst.exports.calc_tier(30, 1) &&
      inst.exports.calc_tier(12, 0) === origInst.exports.calc_tier(12, 0) &&
      inst.exports.mix_checksum(12, 5) === origInst.exports.mix_checksum(12, 5);
    out[strat] = {
      origBytes: origBuf.length,
      hardenedBytes: hardBuf.length,
      validWasm: valid,
      parityOk: Boolean(parity),
      exportsAfter: inst ? Object.keys(inst.exports) : [],
      stats: res.stats,
    };
  }
  return out;
}

async function runPythonTests() {
  const outDir = path.join(RECOVERED_DIR, "python");
  fs.mkdirSync(outDir, { recursive: true });
  const pyOrigPath = path.join(FIXTURES_DIR, "python", "engine.py");
  const pyHardPath = path.join(HARDENED_DIR, "python", "engine.py");
  const expected = JSON.parse(execFileSync("python", [pyOrigPath], { encoding: "utf8" }).trim());

  const pyResMap = {};
  for (const strat of ["Py-1-naive", "Py-2-ast-dataflow"]) {
    const res = unblaPythonSource(pyHardPath, strat);
    const outPath = path.join(outDir, `engine-${strat}.py`);
    fs.writeFileSync(outPath, res.code, "utf8");
    let execOk = false;
    let execErr = null;
    try {
      const actual = JSON.parse(execFileSync("python", [outPath], { encoding: "utf8" }).trim());
      execOk = JSON.stringify(actual) === JSON.stringify(expected);
    } catch (e) {
      execErr = (e.stderr || e.message || "").split("\n").slice(-3).join(" | ");
    }
    pyResMap[strat] = {
      origBytes: fs.statSync(pyOrigPath).size,
      hardenedBytes: fs.statSync(pyHardPath).size,
      recoveredBytes: Buffer.byteLength(res.code, "utf8"),
      execOk,
      execErr,
      diagnostics: res.diagnostics,
    };
  }

  const pyc313Out = path.join(outDir, "engine.cpython-313.pyc");
  const pyc313Stats = unblaPythonPyc(path.join(HARDENED_DIR, "python", "engine.cpython-313.pyc"), pyc313Out);
  const pyc313Run = JSON.parse(execFileSync("python", [pyc313Out], { encoding: "utf8" }).trim());

  const pyc312Out = path.join(outDir, "engine-312magic.pyc");
  const pyc312Stats = unblaPythonPyc(path.join(HARDENED_DIR, "python", "engine-312magic.pyc"), pyc312Out);

  return {
    source: pyResMap,
    pyc313: {
      ...pyc313Stats,
      execMatchesOrig: JSON.stringify(pyc313Run) === JSON.stringify(expected),
    },
    pyc312: pyc312Stats,
  };
}

async function runDataTests() {
  const outDir = path.join(RECOVERED_DIR, "data");
  fs.mkdirSync(outDir, { recursive: true });

  // SQLite with --sqlite-eval-trap
  const sqlOrig = path.join(GEN_DIR, "store.sqlite");
  const sqlHard = path.join(HARDENED_DIR, "data", "store.sqlite");
  const sqlRec = path.join(outDir, "store.sqlite");
  // First demonstrate stock sqlite trap on hardened db!
  let trapTriggeredOnHardened = false;
  try {
    const trapDb = new DatabaseSync(sqlHard, { readOnly: true });
    trapDb.prepare("PRAGMA integrity_check").all();
    trapDb.close();
  } catch (err) {
    trapTriggeredOnHardened = /unknown function|no such function.*enclave_unseal_payload/i.test(err.message);
  }
  const sqlStats = unblaSqliteFile(sqlHard, sqlRec);
  const recDb = new DatabaseSync(sqlRec, { readOnly: true });
  const users = recDb.prepare("SELECT email, plan FROM users ORDER BY id").all();
  const licenses = recDb.prepare("SELECT user_id, seat_limit, region FROM licenses ORDER BY id").all();
  recDb.close();

  // Safetensors
  const stOrig = fs.readFileSync(path.join(GEN_DIR, "weights.safetensors"));
  const stHard = fs.readFileSync(path.join(HARDENED_DIR, "data", "weights.safetensors"));
  const stUnbla = unblaSafetensors(stHard);
  fs.writeFileSync(path.join(outDir, "weights.safetensors"), stUnbla.buffer);
  const origStData = stOrig.subarray(8 + Number(stOrig.readBigUInt64LE(0)));

  // GGUF
  const ggufOrig = fs.readFileSync(path.join(GEN_DIR, "model.gguf"));
  const ggufHard = fs.readFileSync(path.join(HARDENED_DIR, "data", "model.gguf"));
  const ggufUnbla = unblaGguf(ggufHard);
  fs.writeFileSync(path.join(outDir, "model.gguf"), ggufUnbla.buffer);

  return {
    sqlite: {
      trapTriggeredOnHardened,
      stats: sqlStats,
      recoveredUsersCount: users.length,
      recoveredLicensesCount: licenses.length,
    },
    safetensors: {
      ...stUnbla.stats,
      origBytes: stOrig.length,
      exactWholeFileShaMatchOrig: sha256(stUnbla.buffer) === sha256(stOrig),
      exactTensorWeightsShaMatchOrig: sha256(stUnbla.tensorDataRegion) === sha256(origStData),
    },
    gguf: {
      ...ggufUnbla.stats,
      origBytes: ggufOrig.length,
      exactWholeFileShaMatchOrig: sha256(ggufUnbla.buffer) === sha256(ggufOrig),
      exactTensorWeightsShaMatchOrig: sha256(ggufUnbla.tensorDataRegion) === sha256(ggufOrig.subarray(ggufOrig.length - 64)),
    },
  };
}

async function main() {
  const fullReport = {
    js: await runJsComparison(),
    electron: await runElectronTests(),
    native: await runNativeTests(),
    wasm: await runWasmTests(),
    python: await runPythonTests(),
    data: await runDataTests(),
  };
  fs.writeFileSync(
    path.join(RECOVERED_DIR, "unbla-results.json"),
    JSON.stringify(fullReport, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2)
  );
  console.log(
    JSON.stringify(fullReport, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2)
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
