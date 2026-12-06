import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import * as t from "@babel/types";
import type {
  BlaDetectionReport,
  BlaIntensityConfidence,
  BlaIntensityEstimate,
  DetectOptions,
  FindingStrength,
  HardeningFinding,
  HardeningFindingInput,
  UnblaFormat,
} from "./types.js";
import { detectUnblaFormat } from "./detect.js";
import { parseJsAst, traverse, generate, analyzeBlaJsHarness } from "../passes/js/js-ast-shared.js";
import { isBlaPrngIdentifier } from "../passes/js/js-post-polish.js";
import { isStructuralHoneySourceMap, unpackAsar, unblaElectronFuses } from "../passes/electron/asar-and-fuses.js";
import { unblaWasm } from "../passes/wasm/wasm.js";
import { unblaNativeBinary } from "../passes/native/native.js";
import { inspectPythonSource, inspectPythonPyc } from "../passes/python/python.js";
import { unblaSafetensors, unblaGguf } from "../passes/data/data-formats.js";
import { unblaZipOrApk, unblaDex, unblaIl2cppMetadata, unblaApplePlist } from "../passes/containers/containers.js";
import {
  unblaDotnetManaged,
  unblaJvmClass,
  unblaBeam,
  unblaEvmBytecode,
  unblaPcap,
  unblaGpuPtx,
  unblaUf2Firmware,
} from "../passes/bytecode-and-media/bytecode-and-media.js";

const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn"]);
const BLA_RESIDUE_DIRS = new Set([".bla-hardened", ".tmp-bla-state"]);
const BLA_META_FILES = new Set([
  ".bla-manifest.json",
  ".bla-sidecar.v1.json",
  "bind-scope.json",
  "bla-harden-summary.json",
  "integrity-coverage.json",
]);

const BLA_SCRAMBLED_COMMENT_RE =
  /^\s*(?:(?:normalize|validate|reconcile|flush|resolve|coalesce|dispatch|rebalance|prefetch|memoize|serialize|throttle|sanitize|reindex|warm|drain)\s+the\s+(?:payload|request|response|session|token bucket|cache entry|buffer|config|handler|context|record|batch|queue|stream|manifest|descriptor|frame|chunk|index|snapshot)\b|(?:payload|request|response|session|token bucket|cache entry|buffer|config|handler|context|record|batch|queue|stream|manifest|descriptor|frame|chunk|index|snapshot)\s+(?:path:|—)|TODO\([0-9a-f]{4}\):|(?:reconcile session epoch|derive ledger digest|normalize envelope frame|hydrate runtime cache|project quota policy)\s*\([0-9a-f]{6}\)|(?:runtime attestation boundary|sealed execution checkpoint|attestation handshake marker|runtime integrity checkpoint|sealed state reconciliation point|enclave transition boundary|attestation epoch marker|sealed runtime checkpoint|attested transition boundary|Must preserve exact round count|Fallback reconciliation path when warm snapshot|Keep 32-bit unsigned mix width|Guard protects against re-entrant microtask flush))/i;

const BLA_DECOY_PRNG_TAG_RE = /^[a-z]{3,}(?:[A-Z][a-z]+)+_[0-9a-f]{3,4}$/;
const BLA_EARLY_SORT_IDENT_RE = /^\$[a-z0-9]{2}[A-Z][a-z]+[A-Z][a-z]+[A-Z0-9][a-z0-9]{2,5}$/;
const SCRIPT_TAG_EXEC_TYPES = new Set([
  "",
  "module",
  "text/javascript",
  "application/javascript",
  "text/ecmascript",
  "application/ecmascript",
]);
const BUN_TRAILER = Buffer.from("\n---- Bun! ----\n", "latin1");
const ELECTRON_FUSE_SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");

const BLA_SQLITE_HONEY_TABLES = new Set([
  "keyHierarchy",
  "attestationLedger",
  "sessionLeases",
  "enclave_key_hierarchy",
  "tpm2_attestation_ledger",
  "zero_trust_session_leases",
  "canary_transport_redaction",
  "system_diagnostic_log",
]);
const BLA_SQLITE_HONEY_VIEWS = new Set(["bla_sidecar_v1", "v_enclave_active_topology"]);

function truncateDetail(str: string, maxLen = 80): string {
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen - 3)}...`;
}

type ActiveBlaIntensity = "stealth" | "balanced" | "maximum" | "bankrupt";

const ACTIVE_INTENSITIES: readonly ActiveBlaIntensity[] = [
  "bankrupt",
  "maximum",
  "balanced",
  "stealth",
];

interface IntensitySignal {
  readonly level: ActiveBlaIntensity;
  readonly weight: number;
  readonly exact: boolean;
  readonly reason: string;
}

function parseBlaIntensityName(value: unknown): ActiveBlaIntensity | null {
  if (typeof value !== "string") return null;
  const lower = value.trim().toLowerCase();
  return (ACTIVE_INTENSITIES as readonly string[]).includes(lower)
    ? (lower as ActiveBlaIntensity)
    : null;
}

interface InternalFinding {
  readonly id: string;
  readonly category: string;
  readonly label: string;
  strength: FindingStrength;
  count: number;
  readonly details: string[];
  readonly files: Set<string>;
}

class FindingCollector {
  private readonly map = new Map<string, InternalFinding>();
  private readonly intensitySignals: IntensitySignal[] = [];
  readonly companions = new Set<string>();
  readonly affectedFiles = new Set<string>();

  addCompanion(relPath: string): void {
    this.companions.add(relPath);
    this.affectedFiles.add(relPath);
  }

  addIntensityVote(
    level: ActiveBlaIntensity,
    weight: number,
    reason: string,
    exact = false
  ): void {
    this.intensitySignals.push({ level, weight, exact, reason });
  }

  addIntensityRangeVote(
    levels: readonly ActiveBlaIntensity[],
    weight: number,
    reason: string
  ): void {
    for (const level of levels) {
      this.intensitySignals.push({ level, weight, exact: false, reason });
    }
  }

  inspectManifestJson(text: string, sourceRef: string): void {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const direct = parseBlaIntensityName(parsed.intensity);
      if (direct) {
        this.addIntensityVote(direct, 100, `${sourceRef} declares intensity="${direct}"`, true);
      }
    } catch {
      // ignore invalid manifest JSON
    }
  }

  estimateIntensity(detected: boolean): BlaIntensityEstimate {
    if (!detected) {
      return { level: "none", confidence: "none", basis: [] };
    }

    const exactSignals = this.intensitySignals.filter((s) => s.exact);
    if (exactSignals.length > 0) {
      const exactScores: Record<ActiveBlaIntensity, number> = {
        stealth: 0,
        balanced: 0,
        maximum: 0,
        bankrupt: 0,
      };
      for (const sig of exactSignals) {
        exactScores[sig.level] += sig.weight;
      }
      const winner = ACTIVE_INTENSITIES.reduce((best, cur) =>
        exactScores[cur] > exactScores[best] ? cur : best
      );
      const reasons = [
        ...new Set([
          ...exactSignals.filter((s) => s.level === winner).map((s) => s.reason),
          ...this.intensitySignals
            .filter((s) => !s.exact && s.level === winner)
            .map((s) => s.reason),
        ]),
      ].slice(0, 4);
      return { level: winner, confidence: "exact", basis: reasons };
    }

    if (this.intensitySignals.length === 0) {
      return {
        level: "unknown",
        confidence: "low",
        basis: ["Detected BLA hardening without tier-discriminating metrics"],
      };
    }

    const scores: Record<ActiveBlaIntensity, number> = {
      stealth: 0,
      balanced: 0,
      maximum: 0,
      bankrupt: 0,
    };
    for (const sig of this.intensitySignals) {
      scores[sig.level] += sig.weight;
    }

    const ranked = [...ACTIVE_INTENSITIES].sort((a, b) => scores[b] - scores[a]);
    const top = ranked[0]!;
    const runnerUp = ranked[1]!;
    const topScore = scores[top];
    const secondScore = scores[runnerUp];
    const margin = topScore - secondScore;

    if (topScore === 0) {
      return { level: "unknown", confidence: "low", basis: [] };
    }

    if (margin === 0) {
      const tied = ranked.filter((lvl) => scores[lvl] === topScore);
      const tiedReasons = [
        ...new Set(
          this.intensitySignals
            .filter((s) => tied.includes(s.level))
            .map((s) => s.reason)
        ),
      ].slice(0, 3);
      return {
        level: "unknown",
        confidence: "low",
        basis: [
          `Ambiguous between ${tied.join(" / ")} (standalone file signatures match multiple tiers)`,
          ...tiedReasons,
        ].slice(0, 4),
      };
    }

    const confidence: BlaIntensityConfidence =
      margin >= 25 || (topScore >= 40 && margin >= 12)
        ? "high"
        : margin >= 8
          ? "medium"
          : "low";

    const basis = [
      ...new Set(
        this.intensitySignals
          .filter((s) => s.level === top)
          .sort((a, b) => b.weight - a.weight)
          .map((s) => s.reason)
      ),
    ].slice(0, 4);

    return { level: top, confidence, basis };
  }

  add(entry: HardeningFindingInput, fileRef: string | null = null): void {
    const existing = this.map.get(entry.id);
    const det = entry.details ? truncateDetail(entry.details) : null;
    if (!existing) {
      this.map.set(entry.id, {
        id: entry.id,
        category: entry.category,
        label: entry.label,
        strength: entry.strength ?? "high",
        count: entry.count ?? 1,
        details: det ? [det] : [],
        files: new Set(fileRef ? [fileRef] : []),
      });
    } else {
      existing.count += entry.count ?? 1;
      if (entry.strength === "high") existing.strength = "high";
      if (det && !existing.details.includes(det)) {
        existing.details.push(det);
      }
      if (fileRef) existing.files.add(fileRef);
    }
    if (fileRef && (entry.strength ?? "high") !== "info") {
      this.affectedFiles.add(fileRef);
    }
  }

  toArray(): HardeningFinding[] {
    return [...this.map.values()].map((item) => {
      const files = [...item.files];
      const summaryDetails =
        files.length > 1 && item.count > files.length
          ? `${item.count} hits across ${files.length} files`
          : item.details.slice(0, 4).join("; ");
      return {
        id: item.id,
        category: item.category,
        label: item.label,
        strength: item.strength,
        count: item.count,
        ...(summaryDetails ? { details: summaryDetails } : {}),
        ...(files.length > 0 ? { files: files.slice(0, 10) } : {}),
      };
    });
  }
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

function readWasmStr(buf: Buffer, pos: number): { readonly value: string; readonly next: number } {
  const len = readUleb(buf, pos);
  const str = buf.subarray(len.next, len.next + len.value).toString("utf8");
  return { value: str, next: len.next + len.value };
}

function isBlaWasmCustomSection(name: string, payload: Buffer): boolean {
  if (/^(linking|dylink(\.\d+)?|reloc\.|producers|target_features|sourceMappingURL|external_debug_info|\.debug_)/.test(name)) {
    return false;
  }
  if (name === "bla.sidecar.v1" || /^bla\./.test(name) || /^enclave\.attestation\./.test(name)) {
    return true;
  }
  if (/^(pkg\.manifest|vendor\.attest|telemetry\.lease|runtime\.diag|symbol\.index|abi\.descriptor)\./.test(name)) {
    return true;
  }
  const sample = payload.subarray(0, Math.min(payload.length, 4096)).toString("latin1");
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

function isBlaCompileHeader(baseName: string, buf: Buffer): boolean {
  if (baseName !== "bla_shield.h" && baseName !== "bla_shield.rs" && baseName !== "bla_shield.go") {
    return false;
  }
  const text = buf.toString("utf8");
  if (baseName === "bla_shield.h") return text.includes("BLA_SHIELD_H") && text.includes("enclave_tarpit_fn_");
  if (baseName === "bla_shield.rs") return text.includes("BLA_RUSTC_OVERFLOW_TABLE") && text.includes("enclave_tarpit_");
  return text.includes("EnclaveManifests") && text.includes("EnclaveTarpit");
}

function isScrambledIdent(name: string): boolean {
  if (typeof name !== "string" || /^_bla/.test(name)) return false;
  return (
    BLA_DECOY_PRNG_TAG_RE.test(name) ||
    BLA_EARLY_SORT_IDENT_RE.test(name) ||
    (isBlaPrngIdentifier(name) && /\d/.test(name))
  );
}

function hasBitwiseOp(node: t.Expression): boolean {
  let found = false;
  const wrapped = t.file(t.program([t.expressionStatement(t.cloneNode(node, true))]));
  traverse(wrapped, {
    BinaryExpression(p) {
      if (["^", "&", "|", "<<", ">>", ">>>"].includes(p.node.operator)) {
        found = true;
        p.stop();
      }
    },
    UnaryExpression(p) {
      if (p.node.operator === "~") {
        found = true;
        p.stop();
      }
    },
  });
  return found;
}

function classifyJsSubtype(code: string, filename: string): string {
  const ext = path.extname(filename).toLowerCase();
  if (/\.d\.[cm]?ts$/i.test(filename)) return "TypeScript Declaration (.d.ts)";
  if ([".ts", ".tsx", ".mts", ".cts"].includes(ext)) return "TypeScript Source Module";
  if (ext === ".mjs" || /^\s*(?:import|export)\b/m.test(code)) return "JavaScript ES Module (ESM)";
  if (ext === ".cjs" || /\b(?:module\.exports|exports\.|require\()/.test(code)) return "Node.js CommonJS Module";
  return "JavaScript Script / Bundle";
}

function inspectJsCode(source: string, filename: string, collector: FindingCollector, fileRef: string): void {
  if (!source.trim()) return;

  if (
    source.includes("/* BLA_BIND_SCOPE_CHECK") ||
    source.includes("(function BLA_BIND_SCOPE_CHECK()") ||
    (source.includes("bla-bind-scope/v1") && source.includes("BLA bind-scope:"))
  ) {
    collector.add(
      {
        id: "js-bind-scope",
        category: "JS",
        label: "Bind-scope integrity contract IIFE (bla-bind-scope/v1)",
        strength: "high",
      },
      fileRef
    );
  }

  if (
    /__(?:blaAsarSidecarDigest|blaSidecarDigest)|_bla(?:Asar)?Sidecar\b|sidecar\.v1\.json|integrity binding mismatch/.test(source) ||
    (/createHash\(["']sha256["']\)/.test(source) && /missing:/.test(source) && /__expected/.test(source) && /0xffffffff/i.test(source))
  ) {
    collector.add(
      {
        id: "js-sidecar-preamble",
        category: "JS",
        label: "Sidecar integrity verification preamble",
        strength: "high",
      },
      fileRef
    );
  }

  const pdMatches = source.match(/_blaPd(?:Local)?_[0-9a-f]{10}\b/gi);
  if (pdMatches && pdMatches.length > 0) {
    const uniq = new Set(pdMatches).size;
    collector.add(
      {
        id: "js-panel-derive",
        category: "JS",
        label: "One-way panel-derive symbol scrubbing (_blaPd_*)",
        strength: "high",
        count: uniq,
        details: `${uniq} symbol(s)`,
      },
      fileRef
    );
  }

  const opsMatches = source.match(/\bops_[0-9a-f]{4}_[A-Za-z0-9_]+\b/g);
  if (opsMatches && opsMatches.length > 0) {
    const uniq = new Set(opsMatches).size;
    collector.add(
      {
        id: "js-wasm-ops-bridge",
        category: "JS",
        label: "Cross-module WASM ops_<4hex>_* export bridge",
        strength: "high",
        count: uniq,
        details: `${uniq} export alias(es)`,
      },
      fileRef
    );
  }

  let ast: t.File;
  try {
    ast = parseJsAst(source, filename);
  } catch {
    return;
  }

  let honeyMapFound = false;
  let scrambledCommentHits = 0;
  let hasTsNoCheck = false;
  if (Array.isArray(ast.comments)) {
    for (const c of ast.comments) {
      const val = String(c.value || "").trim();
      if (val === "@ts-nocheck") hasTsNoCheck = true;
      if (val.startsWith("# sourceMappingURL=data:application/json")) {
        const b64Idx = val.indexOf("base64,");
        if (b64Idx !== -1) {
          try {
            const jsonText = Buffer.from(val.slice(b64Idx + 7), "base64").toString("utf8");
            if (isStructuralHoneySourceMap(jsonText)) honeyMapFound = true;
          } catch {
            // ignore
          }
        }
      } else if (BLA_SCRAMBLED_COMMENT_RE.test(val) || val.includes("enclave_tee_ring0_attestation_domain_")) {
        scrambledCommentHits += 1;
      }
    }
  }
  if (honeyMapFound) {
    collector.add(
      {
        id: "js-honey-sourcemap",
        category: "JS",
        label: "Inline structural honey sourceMappingURL payload",
        strength: "high",
      },
      fileRef
    );
  }
  if (scrambledCommentHits > 0 || (hasTsNoCheck && honeyMapFound)) {
    collector.add(
      {
        id: "js-honey-comments",
        category: "JS",
        label: "Cognitive armor / synthetic decoy comments",
        strength: scrambledCommentHits > 0 ? "high" : "medium",
        count: Math.max(1, scrambledCommentHits),
      },
      fileRef
    );
  }

  const harness = analyzeBlaJsHarness(ast);
  const harnessParts: string[] = [];
  if (harness.stateRingVarName) harnessParts.push("state-ring");
  if (harness.shadowHeapVarName) harnessParts.push("shadow-heap");
  if (harness.corpusName || harness.corpusFnName) harnessParts.push("containment-corpus");
  if (harness.matrixVarName) harnessParts.push("state-matrix");
  if (harness.runtimeSeedVarName) harnessParts.push(harness.runtimeSeedHasEntropy ? "entropy-runtime-seed" : "runtime-seed");
  if (harness.stepperFnNames.size > 0) harnessParts.push("slot-steppers");

  if (harnessParts.length > 0) {
    collector.add(
      {
        id: "js-runtime-harness",
        category: "JS",
        label: "Runtime control-flow harness & state ring guards",
        strength: "high",
        details: harnessParts.join(", "),
      },
      fileRef
    );
  }

  if (harness.selfSealFnNames.size > 0 || /NODE_OPTIONS|node:inspector|~self-digest-/.test(source)) {
    collector.add(
      {
        id: "js-self-seal",
        category: "JS",
        label: "Self-seal / anti-debug / inspector integrity check",
        strength: "high",
      },
      fileRef
    );
  }

  let frameSeedVars = 0;
  let mbaTernaries = 0;
  let encodedStringIifes = 0;
  let stage2DecoderFns = 0;
  let definePropNames = 0;
  let opaqueIfs = 0;
  let decoyHoneypots = 0;
  let shadowHeapSlotCount = 0;
  let enclaveManifestCount = 0;
  const scrambledIdents = new Set<string>();

  const unwrapFreezeArray = (node: t.Expression | null | undefined): t.ArrayExpression | null => {
    if (!node) return null;
    if (node.type === "ArrayExpression") return node;
    if (
      node.type === "CallExpression" &&
      node.callee.type === "MemberExpression" &&
      node.callee.object.type === "Identifier" &&
      node.callee.object.name === "Object" &&
      node.callee.property.type === "Identifier" &&
      node.callee.property.name === "freeze" &&
      node.arguments[0]?.type === "ArrayExpression"
    ) {
      return node.arguments[0];
    }
    return null;
  };

  const countShadowHeapSlotsInInit = (init: t.Expression | null | undefined): number => {
    if (!init || init.type !== "ObjectExpression") return 0;
    for (const prop of init.properties) {
      if (prop.type !== "ObjectProperty" || prop.value.type !== "ArrayExpression") continue;
      const elems = prop.value.elements;
      if (
        elems.length > 0 &&
        elems.some(
          (el) =>
            el?.type === "ObjectExpression" &&
            el.properties.some(
              (inner) =>
                inner.type === "ObjectProperty" &&
                inner.key.type === "Identifier" &&
                inner.key.name === "slotId"
            )
        )
      ) {
        return elems.length;
      }
    }
    return 0;
  };

  traverse(ast, {
    Identifier(p) {
      if (isScrambledIdent(p.node.name)) {
        scrambledIdents.add(p.node.name);
      }
      if (/^(?:_enclaveManifests|_runtimeStateManifest|systemDiagnosticLog_|canaryCredentialHoneypot_|probeCanaryHoneypot_|collectEnvironmentDiagnostics_|crashSignalHandler_|diffFrontier_)/.test(p.node.name)) {
        decoyHoneypots += 1;
      }
    },
    VariableDeclarator(p) {
      if (p.node.id.type === "Identifier" && p.node.init) {
        const name = p.node.id.name;
        const detectedSlots =
          p.node.init.type === "ObjectExpression" ? countShadowHeapSlotsInInit(p.node.init) : 0;
        if (detectedSlots > 0) {
          shadowHeapSlotCount = Math.max(shadowHeapSlotCount, detectedSlots);
        }
        if (name.startsWith("_enclaveManifests")) {
          const arr = unwrapFreezeArray(p.node.init);
          if (arr) enclaveManifestCount = Math.max(enclaveManifestCount, arr.elements.length);
        }
        const initCode = generate(p.node.init).code;
        if (
          name.startsWith("_frameSeed") ||
          (harness.runtimeSeedVarName && initCode.includes(harness.runtimeSeedVarName)) ||
          (harness.runtimeEpochAliasName && initCode.includes(harness.runtimeEpochAliasName))
        ) {
          frameSeedVars += 1;
        }
      }
    },
    FunctionDeclaration(p) {
      const txt = generate(p.node).code;
      const fnName = p.node.id?.name ?? "";
      if (
        txt.length < 3000 &&
        /from\([^,]+,\s*["'](?:hex|base64)["']\)|String\.fromCharCode/.test(txt) &&
        (/\^/.test(txt) || /charCodeAt/.test(txt)) &&
        (/^_[a-z0-9_]+$/i.test(fnName) || isScrambledIdent(fnName) || harness.harnessNames.size > 0)
      ) {
        stage2DecoderFns += 1;
      }
    },
    CallExpression(p) {
      const callee = p.node.callee;
      if (callee.type === "FunctionExpression" && p.node.arguments.length <= 2) {
        const bodyTxt = generate(callee).code;
        if (bodyTxt.includes("fromCharCode") && (bodyTxt.includes("^") || bodyTxt.includes("charCodeAt") || bodyTxt.includes(">>"))) {
          encodedStringIifes += 1;
        }
      }
      const secondArg = p.node.arguments[1];
      if (
        callee.type === "MemberExpression" &&
        callee.object.type === "Identifier" &&
        callee.object.name === "Object" &&
        callee.property.type === "Identifier" &&
        callee.property.name === "defineProperty" &&
        secondArg?.type === "StringLiteral" &&
        secondArg.value === "name"
      ) {
        definePropNames += 1;
      }
    },
    ConditionalExpression(p) {
      const { test, consequent, alternate } = p.node;
      const testTxt = generate(test).code;
      if (/typeof\s+[^=]+\s*===\s*["']number["']/.test(testTxt) && hasBitwiseOp(consequent) && hasBitwiseOp(alternate)) {
        mbaTernaries += 1;
      }
    },
    IfStatement(p) {
      const tst = p.node.test;
      const tstTxt = generate(tst).code;
      if (
        /_frameSeed\b|runtimeEpoch\b|runtimeSeed\b|_runtimeStateMatrix_/.test(tstTxt) &&
        !/^typeof\b/.test(tstTxt)
      ) {
        opaqueIfs += 1;
      } else if (tst.type === "BooleanLiteral" && tst.value === false && (frameSeedVars > 0 || harnessParts.length > 0)) {
        opaqueIfs += 1;
      }
    },
  });

  if (decoyHoneypots > 0) {
    collector.add(
      {
        id: "js-decoy-honeypots",
        category: "JS",
        label: "Decoy manifests, telemetry logs & canary honeypot probes",
        strength: "high",
        count: decoyHoneypots,
      },
      fileRef
    );
  }

  if (frameSeedVars > 0 || opaqueIfs > 0) {
    collector.add(
      {
        id: "js-opaque-predicates",
        category: "JS",
        label: "Frame-seed / runtime-epoch opaque predicates & dead branches",
        strength: "high",
        count: frameSeedVars + opaqueIfs,
        details: `${frameSeedVars} frame-seed binding(s), ${opaqueIfs} opaque branch(es)`,
      },
      fileRef
    );
  }

  if (mbaTernaries > 0) {
    collector.add(
      {
        id: "js-mba-arithmetic",
        category: "JS",
        label: "Mixed Boolean Arithmetic (MBA) encoded expressions",
        strength: mbaTernaries >= 2 || harnessParts.length > 0 ? "high" : "medium",
        count: mbaTernaries,
      },
      fileRef
    );
  }

  if (encodedStringIifes > 0 || stage2DecoderFns > 0) {
    collector.add(
      {
        id: "js-string-encoding",
        category: "JS",
        label: "Encrypted / nibble / XOR encoded string decoders",
        strength: "high",
        count: encodedStringIifes + stage2DecoderFns,
        details: `${encodedStringIifes} IIFE decoder(s), ${stage2DecoderFns} string-pool decoder(s)`,
      },
      fileRef
    );
  }

  if (scrambledIdents.size >= 2) {
    collector.add(
      {
        id: "js-prng-identifiers",
        category: "JS",
        label: "One-way PRNG symbol/identifier scrambling",
        strength: scrambledIdents.size >= 3 || harnessParts.length > 0 ? "high" : "medium",
        count: scrambledIdents.size,
        details: `${scrambledIdents.size} scrambled identifier(s)`,
      },
      fileRef
    );
  }

  if (definePropNames > 0 && (scrambledIdents.size >= 2 || harnessParts.length > 0 || encodedStringIifes > 0)) {
    collector.add(
      {
        id: "js-define-prop-name",
        category: "JS",
        label: 'Object.defineProperty(..., "name", ...) function name wrappers',
        strength: "high",
        count: definePropNames,
      },
      fileRef
    );
  }

  // Intensity signals from JS AST structure
  if (shadowHeapSlotCount > 0) {
    if (shadowHeapSlotCount >= 55) {
      collector.addIntensityVote("bankrupt", 32, `JS shadowHeap has ${shadowHeapSlotCount} slots (bankrupt=64)`);
    } else if (shadowHeapSlotCount >= 39) {
      collector.addIntensityVote("maximum", 28, `JS shadowHeap has ${shadowHeapSlotCount} slots (maximum=48)`);
    } else if (shadowHeapSlotCount >= 21) {
      collector.addIntensityVote("balanced", 28, `JS shadowHeap has ${shadowHeapSlotCount} slots (balanced=32)`);
    } else {
      collector.addIntensityVote("stealth", 28, `JS shadowHeap has ${shadowHeapSlotCount} slots (stealth=16)`);
    }
  }
  if (enclaveManifestCount > 0) {
    if (enclaveManifestCount >= 13) {
      collector.addIntensityVote("bankrupt", 20, `JS chaff manifest has ${enclaveManifestCount} entries (bankrupt=16)`);
    } else if (enclaveManifestCount >= 8) {
      collector.addIntensityVote("maximum", 18, `JS chaff manifest has ${enclaveManifestCount} entries (maximum=10)`);
    } else if (enclaveManifestCount >= 5) {
      collector.addIntensityVote("balanced", 18, `JS chaff manifest has ${enclaveManifestCount} entries (balanced=6)`);
    } else {
      collector.addIntensityVote("stealth", 18, `JS chaff manifest has ${enclaveManifestCount} entries (stealth=3)`);
    }
  }
  if (encodedStringIifes > 0 || stage2DecoderFns > 0 || mbaTernaries > 0) {
    collector.addIntensityRangeVote(
      ["maximum", "bankrupt"],
      12,
      "JS enables Stage-2 string encoding / MBA arithmetic (maximum+)"
    );
  } else if (harnessParts.length > 0) {
    collector.addIntensityRangeVote(
      ["stealth", "balanced"],
      10,
      "JS omits Stage-2 string encoding / MBA arithmetic (stealth/balanced)"
    );
  }
}

function inspectHtmlBundle(htmlText: string, collector: FindingCollector, fileRef: string): void {
  let idx = 0;
  for (const m of htmlText.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] ?? "";
    const body = m[2] ?? "";
    if (!body.trim()) continue;
    const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const rawType = (typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? "").trim().toLowerCase();
    if (!SCRIPT_TAG_EXEC_TYPES.has(rawType)) continue;
    idx += 1;
    inspectJsCode(body, rawType === "module" ? `inline-${idx}.mjs` : `inline-${idx}.js`, collector, fileRef);
  }
}

function inspectWasmBuffer(buf: Buffer, collector: FindingCollector, fileRef: string): void {
  if (buf.length < 8 || buf.readUInt32LE(0) !== 0x6d736100) return;

  const customSections: string[] = [];
  let customSectionTotalBytes = 0;
  let enclaveExportFlood = 0;
  let maxDecoyExportNameLen = 0;
  let opsExports = 0;

  let pos = 8;
  while (pos < buf.length) {
    const id = buf[pos++] ?? 0;
    const size = readUleb(buf, pos);
    pos = size.next;
    const secEnd = Math.min(buf.length, pos + size.value);
    if (id === 0) {
      const nameRes = readWasmStr(buf, pos);
      const secPayload = buf.subarray(nameRes.next, secEnd);
      if (isBlaWasmCustomSection(nameRes.value, secPayload)) {
        customSections.push(nameRes.value);
        customSectionTotalBytes += secEnd - pos;
      }
    } else if (id === 7) {
      const cnt = readUleb(buf, pos);
      let c = cnt.next;
      for (let i = 0; i < cnt.value && c < secEnd; i += 1) {
        const expName = readWasmStr(buf, c);
        c = expName.next + 1;
        c = readUleb(buf, c).next;
        if (/^(?:enclave_export_|canary_export_0_|diag_[A-Za-z]+Error)/.test(expName.value)) {
          enclaveExportFlood += 1;
          if (expName.value.length > maxDecoyExportNameLen) maxDecoyExportNameLen = expName.value.length;
        } else if (/^ops_[0-9a-f]{4}_/.test(expName.value)) {
          opsExports += 1;
        }
      }
    }
    pos = secEnd;
  }

  if (customSections.length > 0) {
    collector.add(
      {
        id: "wasm-custom-sections",
        category: "WASM",
        label: "Enclave / sidecar / honey custom sections",
        strength: "high",
        count: customSections.length,
        details: [...new Set(customSections)].slice(0, 6).join(", "),
      },
      fileRef
    );
  }
  if (enclaveExportFlood > 0) {
    collector.add(
      {
        id: "wasm-export-flood",
        category: "WASM",
        label: "Enclave decoy export alias flood (enclave_export_* / canary_export_*)",
        strength: "high",
        count: enclaveExportFlood,
      },
      fileRef
    );
  }
  if (opsExports > 0) {
    collector.add(
      {
        id: "wasm-ops-exports",
        category: "WASM",
        label: "Obfuscated WASM export names (ops_<4hex>_*)",
        strength: "high",
        count: opsExports,
      },
      fileRef
    );
  }

  if (enclaveExportFlood >= 50 || maxDecoyExportNameLen >= 4096 || customSectionTotalBytes >= 512 * 1024) {
    collector.addIntensityVote(
      "bankrupt",
      42,
      `WASM interface exhaustion (${enclaveExportFlood} decoy export(s), max name ${maxDecoyExportNameLen}B)`
    );
  } else if (enclaveExportFlood >= 6 || (opsExports > 0 && enclaveExportFlood >= 4)) {
    collector.addIntensityVote(
      "maximum",
      28,
      `WASM maximum export flood (${enclaveExportFlood} decoy export(s)) / ops_* renaming`
    );
  } else if (enclaveExportFlood >= 1) {
    collector.addIntensityVote(
      "balanced",
      22,
      `WASM low-volume decoy exports (${enclaveExportFlood})`
    );
  } else if (customSections.length > 0 && opsExports === 0) {
    collector.addIntensityVote(
      "stealth",
      20,
      "WASM custom decoy sections without export flood"
    );
  }

  try {
    const res = unblaWasm(buf, { strategy: "W-2-symbolic" });
    if (res.stats.strippedFlowerBlocks > 0) {
      collector.add(
        {
          id: "wasm-dead-blocks",
          category: "WASM",
          label: "Opaque-false dead flower instruction blocks (guard; if(void)...end)",
          strength: res.stats.strippedFlowerBlocks >= 3 || customSections.length > 0 || enclaveExportFlood > 0 ? "high" : "medium",
          count: res.stats.strippedFlowerBlocks,
        },
        fileRef
      );
    }
  } catch {
    // non-fatal malformed code body skip
  }
}

function classifyNativeAppType(buf: Buffer): string {
  const hasFuse = buf.includes(ELECTRON_FUSE_SENTINEL);
  const hasBun = buf.includes(BUN_TRAILER);
  const isGo = buf.includes(Buffer.from("\xff Go buildinf:", "latin1")) || buf.includes(Buffer.from("go.buildid", "ascii"));
  const isRust = buf.includes(Buffer.from("/rustc/", "ascii"));

  let base = "Native Binary";
  if (buf.length >= 0x40 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const eLfanew = buf.readUInt32LE(0x3c);
    if (eLfanew + 24 < buf.length && buf.subarray(eLfanew, eLfanew + 4).toString("ascii") === "PE\0\0") {
      const chars = buf.readUInt16LE(eLfanew + 22);
      const magic = eLfanew + 26 <= buf.length ? buf.readUInt16LE(eLfanew + 24) : 0;
      const arch = magic === 0x20b ? "PE32+ (64-bit)" : magic === 0x10b ? "PE32 (32-bit)" : "PE";
      base = (chars & 0x2000) !== 0 ? `Windows ${arch} DLL` : `Windows ${arch} Executable`;
    } else {
      base = "Windows MZ/PE Binary";
    }
  } else if (buf.length >= 18 && buf.subarray(0, 4).toString("ascii") === "\x7fELF") {
    const cls = buf[4] === 2 ? "ELF64" : buf[4] === 1 ? "ELF32" : "ELF";
    const eType = buf.readUInt16LE(16);
    base = eType === 3 ? `Linux ${cls} Shared Object / PIE` : eType === 2 ? `Linux ${cls} Executable` : `Linux ${cls} Binary`;
  } else if (buf.length >= 4) {
    const mBe = buf.readUInt32BE(0);
    if (mBe === 0xcafebabe || mBe === 0xbebafeca) base = "macOS Universal Fat Mach-O Binary";
    else if (mBe === 0xfeedfacf || mBe === 0xcffaedfe) base = "macOS Mach-O 64-bit Binary";
    else if (mBe === 0xfeedface || mBe === 0xcefaedfe) base = "macOS Mach-O 32-bit Binary";
  }

  const tags: string[] = [];
  if (hasFuse) tags.push("Electron V1 Fuses");
  if (hasBun) tags.push("Bun Standalone");
  else if (isGo) tags.push("Go Runtime");
  else if (isRust) tags.push("Rust");
  return tags.length > 0 ? `${base} [${tags.join(", ")}]` : base;
}

function isNativeDecoyIslandAt(buf: Buffer, off: number): boolean {
  if (off < 0 || off + 4 > buf.length) return false;
  const b0 = buf[off]!;
  const b1 = buf[off + 1]!;
  const b2 = buf[off + 2]!;
  const b3 = buf[off + 3]!;
  return (
    (b0 === 0xf3 && b1 === 0x0f && b2 === 0x1e && b3 === 0xfa) ||
    (b0 === 0x55 && b1 === 0x89 && b2 === 0xe5 && b3 === 0x83) ||
    (b0 === 0x5f && b1 === 0x24 && b2 === 0x03 && b3 === 0xd5)
  );
}

function countNativeEnclaveIslands(buf: Buffer): number {
  let islandBlockEnd = -1;
  const elfRtti = buf.indexOf(Buffer.from("_ZTS31EnclaveRing0AttestationVerifier", "ascii"));
  if (elfRtti >= 16 + 64) {
    islandBlockEnd = elfRtti - 16;
  } else {
    const pdbHit = buf.indexOf(Buffer.from("enclave_quorum_", "ascii"));
    if (pdbHit !== -1) {
      const rsds = buf.lastIndexOf(Buffer.from("RSDS", "ascii"), pdbHit);
      if (rsds >= 64 && pdbHit - rsds < 256) islandBlockEnd = rsds;
    }
  }
  if (islandBlockEnd < 64) return 0;

  let count = 0;
  let cursor = islandBlockEnd - 64;
  while (cursor >= 0 && count < 128 && isNativeDecoyIslandAt(buf, cursor)) {
    count += 1;
    cursor -= 64;
  }
  return count;
}

function inspectNativeBuffer(buf: Buffer, collector: FindingCollector, fileRef: string): void {
  if (buf.includes(ELECTRON_FUSE_SENTINEL)) {
    const fuseRes = unblaElectronFuses(buf, { stripDecoySentinels: false });
    if (fuseRes.decoyCount > 0) {
      collector.add(
        {
          id: "electron-fuse-decoy",
          category: "Electron",
          label: "Decoy Electron V1 fuse sentinel blocks (0x39 sentinel bait)",
          strength: "high",
          count: fuseRes.decoyCount,
        },
        fileRef
      );
    }
    if (fuseRes.realCount > 0) {
      const flipped = fuseRes.blocks
        .filter((b) => b.kind === "real-fuse-wire")
        .flatMap((b) => Object.entries(b.fuseDetails).filter(([, v]) => v === "ENABLED").map(([k]) => k));
      collector.add(
        {
          id: "electron-fuse-wire",
          category: "Electron",
          label: "Electron V1 fuse wire present (inspect/tamper policy)",
          strength: "info",
          count: fuseRes.realCount,
          details: flipped.length > 0 ? `enabled: ${flipped.slice(0, 6).join(", ")}` : "all disabled",
        },
        fileRef
      );
    }
  }

  try {
    const res = unblaNativeBinary(buf);
    const actions = res.stats.actions ?? [];
    for (const act of actions) {
      if (act.startsWith("stripped-bun-decoy-trailer")) {
        collector.add(
          {
            id: "native-bun-decoy",
            category: "Native",
            label: "Bun standalone decoy module graph trailer (---- Bun! ----)",
            strength: "high",
            details: act,
          },
          fileRef
        );
      } else if (act.startsWith("zeroed-pe-slack")) {
        collector.add(
          {
            id: "native-pe-slack",
            category: "Native",
            label: "PE section alignment slack poison / decoy RTTI injection",
            strength: "high",
            details: act,
          },
          fileRef
        );
      } else if (act.startsWith("unlinked-")) {
        collector.add(
          {
            id: "native-enclave-section",
            category: "Native",
            label: "Injected native section / segment (.enclave / .go.buildinfo / .isolate / PT_LOAD)",
            strength: "high",
            details: act,
          },
          fileRef
        );
      } else if (act.startsWith("restored-native-") || act.startsWith("relocated-shstrtab")) {
        collector.add(
          {
            id: "native-elf-relocated-headers",
            category: "Native",
            label: "Relocated ELF program/section header table (e_phoff / .shstrtab)",
            strength: "high",
            details: act,
          },
          fileRef
        );
      } else if (act.startsWith("carved-native-eof-trailer")) {
        collector.add(
          {
            id: "native-eof-trailer",
            category: "Native",
            label: "Appended native EOF decoy/signature trailer (.dep-v0 / Go buildinf / BLA magic)",
            strength: "high",
            details: act,
          },
          fileRef
        );
      } else if (act.startsWith("zeroed-native-insection-marker")) {
        collector.add(
          {
            id: "native-insection-markers",
            category: "Native",
            label: "Embedded BLA RTTI / zero-trust shim / diagnostic strings",
            strength: "high",
            details: act,
          },
          fileRef
        );
      }
    }
    if (res.strategy === "N-1-eof-carve" && (res.stats.bytesRemoved ?? 0) > 0) {
      collector.add(
        {
          id: "native-eof-trailer",
          category: "Native",
          label: "Appended native EOF decoy/signature trailer (.dep-v0 / Go buildinf / BLA magic)",
          strength: "high",
          details: `${res.stats.matchedMarker ?? "trailer"} (${res.stats.bytesRemoved ?? 0} byte(s))`,
        },
        fileRef
      );
    }

    const islands = countNativeEnclaveIslands(buf);
    if (islands > 0) {
      if (islands >= 28) {
        collector.addIntensityVote("bankrupt", 28, `Native .enclave has ${islands} decoy code islands (bankrupt=32)`);
      } else if (islands >= 20) {
        collector.addIntensityVote("maximum", 26, `Native .enclave has ${islands} decoy code islands (maximum=24)`);
      } else if (islands >= 11) {
        collector.addIntensityVote("balanced", 26, `Native .enclave has ${islands} decoy code islands (balanced=16)`);
      } else {
        collector.addIntensityVote("stealth", 26, `Native .enclave has ${islands} decoy code islands (stealth=8)`);
      }
    }
  } catch {
    // non-fatal native inspect skip
  }
}

function inspectAsarBuffer(buf: Buffer, collector: FindingCollector, fileRef: string): string {
  let appType = "Electron ASAR Application Archive";
  try {
    const unpacked = unpackAsar(buf);
    const pkgFile = unpacked.files.find((f) => f.relativePath === "package.json");
    if (pkgFile) {
      try {
        const pkg = JSON.parse(pkgFile.content.toString("utf8")) as Record<string, unknown>;
        const pkgName = typeof pkg.name === "string" ? ` (${pkg.name})` : "";
        const deps = {
          ...((pkg.dependencies && typeof pkg.dependencies === "object" ? pkg.dependencies : {}) as Record<string, unknown>),
          ...((pkg.devDependencies && typeof pkg.devDependencies === "object" ? pkg.devDependencies : {}) as Record<string, unknown>),
        };
        if (deps.electron || pkg.main) {
          appType = `Electron Desktop App${pkgName}`;
        }
      } catch {
        // ignore invalid package.json
      }
    }

    let asarShardCount = 0;
    for (const f of unpacked.files) {
      if (f.relativePath === ".bla-manifest.json" || f.relativePath === "bla-harden-summary.json") {
        collector.inspectManifestJson(f.content.toString("utf8"), `${fileRef}!${f.relativePath}`);
      }
      if (/^(?:enclave\/shards\/|enclave-shards\/)/i.test(f.relativePath)) {
        asarShardCount += 1;
      }
      if (
        BLA_META_FILES.has(f.relativePath) ||
        f.relativePath === ".bla/sidecar.v1.json" ||
        f.relativePath === "enclave/hardware-tee-bridge.js" ||
        /^(?:enclave\/shards\/|enclave-shards\/|enclave\/|\.bla\/)/.test(f.relativePath)
      ) {
        collector.addCompanion(fileRef);
        collector.add(
          {
            id: "asar-enclave-companions",
            category: "Electron/ASAR",
            label: "Injected ASAR enclave shards / sidecar / manifest entries",
            strength: "high",
            details: f.relativePath,
          },
          fileRef
        );
        continue;
      }

      if (f.relativePath.endsWith(".map") && isStructuralHoneySourceMap(f.content.toString("utf8"))) {
        collector.add(
          {
            id: "honey-sourcemap",
            category: "Electron/ASAR",
            label: "Structural honey .map decoy sourcemap(s)",
            strength: "high",
            details: f.relativePath,
          },
          fileRef
        );
        continue;
      }

      if (/\.(?:[cm]?js|tsx?)$/i.test(f.relativePath)) {
        inspectJsCode(f.content.toString("utf8"), f.relativePath, collector, fileRef);
      } else if (/\.html?$/i.test(f.relativePath)) {
        inspectHtmlBundle(f.content.toString("utf8"), collector, fileRef);
      } else if (/\.wasm$/i.test(f.relativePath)) {
        inspectWasmBuffer(f.content, collector, fileRef);
      }
    }

    if (asarShardCount >= 1000) {
      collector.addIntensityVote("bankrupt", 50, `ASAR header amplification (${asarShardCount} enclave shards)`);
    } else if (asarShardCount >= 32) {
      collector.addIntensityVote("maximum", 30, `ASAR enclave shard count (${asarShardCount} shards)`);
    } else if (asarShardCount >= 6) {
      collector.addIntensityVote("balanced", 24, `ASAR enclave shard count (${asarShardCount} shards)`);
    } else if (asarShardCount >= 1) {
      collector.addIntensityVote("stealth", 24, `ASAR enclave shard count (${asarShardCount} shards)`);
    }
  } catch {
    // non-fatal ASAR unpack skip
  }
  return appType;
}

function inspectZipOrApkBuffer(buf: Buffer, isApk: boolean, collector: FindingCollector, fileRef: string): string {
  let appType = isApk ? "Android Application Package (APK)" : "ZIP / JAR Archive";
  try {
    const res = unblaZipOrApk(buf, isApk);
    const pruned = res.stats.pruned;
    const cleanups = res.stats.memberCleanups;
    if (!isApk && (pruned.some((p) => p.includes("classes")) || cleanups.some((c) => c.name.endsWith(".dex")))) {
      appType = "Android APK / DEX Archive";
    }
    for (const p of pruned) {
      collector.add(
        {
          id: "zip-decoy-member",
          category: isApk ? "Android/APK" : "Archive",
          label: "Injected BLA decoy archive member / JNI shard / multidex decoy",
          strength: "high",
          details: p,
        },
        fileRef
      );
    }
    for (const c of cleanups) {
      collector.add(
        {
          id: "zip-member-shield",
          category: isApk ? "Android/APK" : "Archive",
          label: `Hardened archive payload (${c.name})`,
          strength: "high",
          details: JSON.stringify(c),
        },
        fileRef
      );
    }
  } catch {
    // ignore malformed zip
  }
  return appType;
}

function inspectSingleFormat(
  fmt: UnblaFormat,
  fullPath: string,
  buf: Buffer,
  collector: FindingCollector,
  fileRef: string
): string {
  switch (fmt) {
    case "js":
      inspectJsCode(buf.toString("utf8"), fullPath, collector, fileRef);
      return classifyJsSubtype(buf.toString("utf8"), fullPath);
    case "ts-decl":
      return "TypeScript Declaration (.d.ts)";
    case "html-bundle":
      inspectHtmlBundle(buf.toString("utf8"), collector, fileRef);
      return "HTML / Browser Application Bundle";
    case "sourcemap":
      if (isStructuralHoneySourceMap(buf.toString("utf8"))) {
        collector.add(
          {
            id: "honey-sourcemap",
            category: "Companion",
            label: "Structural honey .map decoy sourcemap",
            strength: "high",
          },
          fileRef
        );
      }
      return "JavaScript Source Map (.map)";
    case "asar":
      return inspectAsarBuffer(buf, collector, fileRef);
    case "fuses":
      inspectNativeBuffer(buf, collector, fileRef);
      return "Electron Native Executable / Fuse Block";
    case "native":
      inspectNativeBuffer(buf, collector, fileRef);
      return classifyNativeAppType(buf);
    case "wasm":
      inspectWasmBuffer(buf, collector, fileRef);
      return "WebAssembly Module (.wasm)";
    case "python": {
      try {
        const res = inspectPythonSource(fullPath);
        const d = res.diagnostics;
        if ((d.builtinsAliasesStripped?.length ?? 0) > 0) {
          collector.add(
            {
              id: "py-builtins-alias",
              category: "Python",
              label: "Builtins alias obfuscation (import builtins as ...)",
              strength: "high",
              details: d.builtinsAliasesStripped?.join(", "),
            },
            fileRef
          );
        }
        if (d.decoderFunctionRemoved || (d.stringsDecoded ?? 0) > 0) {
          collector.add(
            {
              id: "py-string-decoder",
              category: "Python",
              label: "Hex/XOR encoded string literal decoder",
              strength: "high",
              count: Math.max(1, d.stringsDecoded ?? 0),
              details: `${d.stringsDecoded ?? 0} decoded string call(s)`,
            },
            fileRef
          );
        }
        if ((d.sidecarHooks ?? 0) > 0) {
          collector.add(
            {
              id: "py-sidecar-hook",
              category: "Python",
              label: "Runtime sidecar integrity binding hook (_install_* / _sc_*)",
              strength: "high",
              count: d.sidecarHooks,
            },
            fileRef
          );
        }
        if ((d.chaffMarkerHits ?? 0) > 0 || (d.deceptionVars ?? 0) > 0) {
          collector.add(
            {
              id: "py-chaff-deception",
              category: "Python",
              label: "Honey chaff diagnostic templates & canary constants",
              strength: "high",
              count: (d.chaffMarkerHits ?? 0) + (d.deceptionVars ?? 0),
            },
            fileRef
          );
        }
        if ((d.wovenStatementsRemoved ?? 0) > 0 || (d.decoyFunctions ?? 0) > 0) {
          collector.add(
            {
              id: "py-ast-decoys",
              category: "Python",
              label: "AST-woven slot mutations, opaque predicates & tarpit decoys",
              strength: "high",
              count: (d.wovenStatementsRemoved ?? 0) + (d.decoyFunctions ?? 0),
              details: `${d.wovenStatementsRemoved ?? 0} woven stmt(s), ${d.decoyFunctions ?? 0} decoy fn(s)`,
            },
            fileRef
          );
        }
        if ((d.selfSealChecks ?? 0) > 0) {
          collector.add(
            {
              id: "py-self-seal",
              category: "Python",
              label: "Self-seal __file__ SHA-256 integrity verification",
              strength: "high",
              count: d.selfSealChecks,
            },
            fileRef
          );
        }

        const chaffTupleCount = d.chaffTupleCount ?? 0;
        const canaryTupleCount = d.canaryTupleCount ?? 0;
        const pyDecoys = d.decoyFunctions ?? 0;
        if (chaffTupleCount >= 13 || canaryTupleCount >= 7) {
          collector.addIntensityVote("bankrupt", 28, `Python chaff/canary tables (${chaffTupleCount} chaff, ${canaryTupleCount} canaries)`);
        } else if (chaffTupleCount >= 9 || canaryTupleCount >= 5) {
          collector.addIntensityVote("maximum", 26, `Python chaff/canary tables (${chaffTupleCount} chaff, ${canaryTupleCount} canaries)`);
        } else if (chaffTupleCount >= 5 || canaryTupleCount >= 3 || (pyDecoys >= 8 && pyDecoys <= 13)) {
          collector.addIntensityVote("balanced", 24, `Python chaff/tarpit profile (${chaffTupleCount} chaff, ${pyDecoys} decoy fns)`);
        } else if ((chaffTupleCount >= 1 && chaffTupleCount <= 4) || (pyDecoys >= 1 && pyDecoys <= 7)) {
          collector.addIntensityVote("stealth", 24, `Python chaff/tarpit profile (${chaffTupleCount} chaff, ${pyDecoys} decoy fns)`);
        }
        if (d.decoderFunctionRemoved || (d.stringsDecoded ?? 0) > 0) {
          collector.addIntensityRangeVote(["maximum", "bankrupt"], 14, "Python encrypted string decoder active (maximum+)");
        } else if ((d.builtinsAliasesStripped?.length ?? 0) > 0 || pyDecoys > 0) {
          collector.addIntensityRangeVote(["stealth", "balanced"], 10, "Python omits encrypted string decoder (stealth/balanced)");
        }
      } catch {
        // non-fatal python skip
      }
      return "Python Source Script (.py)";
    }
    case "pyc": {
      try {
        const stats = inspectPythonPyc(fullPath);
        if (stats.trailingChaffBytesStripped > 0) {
          collector.add(
            {
              id: "pyc-trailing-chaff",
              category: "Python/PYC",
              label: "Trailing bytecode marshal EOF chaff",
              strength: "high",
              count: stats.trailingChaffBytesStripped,
              details: `${stats.trailingChaffBytesStripped} byte(s)`,
            },
            fileRef
          );
        }
        if (stats.removedDecoyCodeObjects > 0) {
          collector.add(
            {
              id: "pyc-decoy-code",
              category: "Python/PYC",
              label: "Unreferenced decoy CodeType objects in co_consts",
              strength: "high",
              count: stats.removedDecoyCodeObjects,
            },
            fileRef
          );
        }
        if (stats.removedSidecarConsts > 0) {
          collector.add(
            {
              id: "pyc-sidecar-consts",
              category: "Python/PYC",
              label: "Embedded __blaPycSidecar constants",
              strength: "high",
              count: stats.removedSidecarConsts,
            },
            fileRef
          );
        }
      } catch {
        // non-fatal pyc skip
      }
      return "Python Compiled Bytecode (.pyc)";
    }
    case "sqlite": {
      try {
        const db = new DatabaseSync(fullPath, { readOnly: true });
        const rows = db
          .prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
          .all() as Array<{ type: string; name: string; sql: string | null }>;
        const tableNames = new Set(rows.filter((r) => r.type === "table").map((r) => r.name));
        const readCount = (tbl: string): number | null => {
          if (!tableNames.has(tbl)) return null;
          try {
            const res = db.prepare(`SELECT COUNT(*) AS cnt FROM "${tbl}"`).get() as { cnt?: number } | undefined;
            return typeof res?.cnt === "number" ? res.cnt : null;
          } catch {
            return null;
          }
        };
        const canaryCnt = readCount("canary_transport_redaction") ?? readCount("system_diagnostic_log");
        const keyRows = readCount("keyHierarchy");
        db.close();
        if (canaryCnt !== null && canaryCnt > 0) {
          if (canaryCnt >= 7) {
            collector.addIntensityVote("bankrupt", 28, `SQLite canary/diagnostic table has ${canaryCnt} rows (bankrupt=8)`);
          } else if (canaryCnt >= 5) {
            collector.addIntensityVote("maximum", 28, `SQLite canary/diagnostic table has ${canaryCnt} rows (maximum=6)`);
          } else if (canaryCnt >= 3) {
            collector.addIntensityVote("balanced", 26, `SQLite canary/diagnostic table has ${canaryCnt} rows (balanced=4)`);
          } else {
            collector.addIntensityVote("stealth", 26, `SQLite canary/diagnostic table has ${canaryCnt} rows (stealth=2)`);
          }
        } else if (keyRows !== null && keyRows > 0) {
          if (keyRows >= 12) {
            collector.addIntensityRangeVote(["maximum", "bankrupt"], 18, `SQLite keyHierarchy has ${keyRows} rows (maximum/bankrupt=16)`);
          } else if (keyRows >= 6) {
            collector.addIntensityVote("balanced", 22, `SQLite keyHierarchy has ${keyRows} rows (balanced=8)`);
          } else {
            collector.addIntensityVote("stealth", 22, `SQLite keyHierarchy has ${keyRows} rows (stealth=4)`);
          }
        }
        for (const r of rows) {
          const sql = String(r.sql ?? "");
          const isHoneyTbl = r.type === "table" && BLA_SQLITE_HONEY_TABLES.has(r.name);
          const isHoneyView = r.type === "view" && BLA_SQLITE_HONEY_VIEWS.has(r.name);
          const hasEvalTrap = /enclave_unseal_payload|ENCLAVE_SEALED:|bla\.sidecar\.v1|bla_sidecar/i.test(sql);
          if (isHoneyTbl || isHoneyView || hasEvalTrap || /enclave|attestation|^canary_|system_diagnostic/i.test(r.name)) {
            collector.add(
              {
                id: hasEvalTrap ? "sqlite-eval-trap" : "sqlite-honey-schema",
                category: "SQLite",
                label: hasEvalTrap
                  ? "SQLite eval-trap / sidecar view (enclave_unseal_payload / bla_sidecar)"
                  : "Injected SQLite honey tables / views",
                strength: "high",
                details: `${r.type} ${r.name}`,
              },
              fileRef
            );
          }
        }
      } catch {
        // non-fatal sqlite skip
      }
      return "SQLite 3 Database";
    }
    case "safetensors": {
      try {
        const res = unblaSafetensors(buf);
        if (res.stats.removedMetadataKeys.length > 0 || res.stats.removedTensorProps.length > 0) {
          collector.add(
            {
              id: "safetensors-meta",
              category: "AI/Model",
              label: "Injected Safetensors enclave/bla metadata & tensor properties",
              strength: "high",
              count: res.stats.removedMetadataKeys.length + res.stats.removedTensorProps.length,
              details: [...res.stats.removedMetadataKeys, ...res.stats.removedTensorProps].slice(0, 4).join(", "),
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "AI/ML Model Weights (Safetensors)";
    }
    case "gguf": {
      try {
        const res = unblaGguf(buf);
        if (res.stats.removedKeys.length > 0) {
          collector.add(
            {
              id: "gguf-meta",
              category: "AI/Model",
              label: "Injected GGUF enclave/bla KV metadata & [BLA-MODEL-SHIELD] banner",
              strength: "high",
              count: res.stats.removedKeys.length,
              details: res.stats.removedKeys.slice(0, 4).join(", "),
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "AI/ML Model Weights (GGUF)";
    }
    case "android-apk":
    case "archive-zip":
      return inspectZipOrApkBuffer(buf, fmt === "android-apk", collector, fileRef);
    case "android-dex": {
      try {
        const res = unblaDex(buf);
        if (res.stats.trailerStrippedBytes > 0) {
          collector.add(
            {
              id: "dex-trailer",
              category: "Android/DEX",
              label: "Appended [BLA-DEX-SHIELD-V1] trailer",
              strength: "high",
              details: `${res.stats.trailerStrippedBytes} byte(s)`,
            },
            fileRef
          );
        }
        if (res.stats.sidecarStringsStripped > 0) {
          collector.add(
            {
              id: "dex-sidecar-strings",
              category: "Android/DEX",
              label: "DEX string-pool bla.sidecar.v1= entries",
              strength: "high",
              count: res.stats.sidecarStringsStripped,
            },
            fileRef
          );
        }
        if (res.stats.isDecoyMultidex) {
          collector.add(
            {
              id: "dex-decoy-multidex",
              category: "Android/DEX",
              label: "Standalone BLA multidex xref decoy (BLA-DEX-XREF-V1 / com/enclave/xref)",
              strength: "high",
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "Android Dalvik Executable (DEX)";
    }
    case "il2cpp-metadata": {
      try {
        const res = unblaIl2cppMetadata(buf);
        if (res.stats.trailerStrippedBytes > 0) {
          collector.add(
            {
              id: "il2cpp-trailer",
              category: "Unity/IL2CPP",
              label: "Appended [BLA-IL2CPP-SHIELD] metadata trailer",
              strength: "high",
              details: `${res.stats.trailerStrippedBytes} byte(s)`,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "Unity IL2CPP Global Metadata";
    }
    case "apple-plist": {
      try {
        const res = unblaApplePlist(buf);
        if (res.stats.removedKeys > 0) {
          collector.add(
            {
              id: "apple-plist-keys",
              category: "Apple/Plist",
              label: "Injected BLA attestation / canary plist keys",
              strength: "high",
              count: res.stats.removedKeys,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "Apple Property List (Info.plist / Entitlements)";
    }
    case "dotnet-managed": {
      try {
        const res = unblaDotnetManaged(buf);
        if (res.stats.strippedBytes > 0) {
          collector.add(
            {
              id: "dotnet-pinvoke-trailer",
              category: ".NET/CLR",
              label: "Appended enclave_pinvoke_unseal_ring0_slot_ PE trailer",
              strength: "high",
              details: `${res.stats.strippedBytes} byte(s)`,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return ".NET / CLR Managed Assembly";
    }
    case "jvm-class": {
      try {
        const res = unblaJvmClass(buf);
        if (res.stats.removedConstantPoolEntries > 0 || res.stats.removedAttributes > 0) {
          collector.add(
            {
              id: "jvm-cp-attr",
              category: "JVM",
              label: "Injected JVM constant pool & BlaEnclaveDelegation attributes",
              strength: "high",
              count: res.stats.removedConstantPoolEntries + res.stats.removedAttributes,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "JVM Java Bytecode (.class)";
    }
    case "erlang-beam": {
      try {
        const res = unblaBeam(buf);
        if (res.stats.chunksRemoved > 0 || res.stats.atomsRemoved > 0) {
          collector.add(
            {
              id: "beam-shield",
              category: "Erlang/BEAM",
              label: "Injected [BLA-BEAM-SHIELD] chunks & bla_beam_canary atoms",
              strength: "high",
              count: res.stats.chunksRemoved + res.stats.atomsRemoved,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "Erlang / Elixir BEAM Module (.beam)";
    }
    case "evm-bytecode": {
      try {
        const res = unblaEvmBytecode(buf);
        if (res.stats.metadataStripped || res.stats.paddingTrimmed > 0) {
          collector.add(
            {
              id: "evm-shield",
              category: "Blockchain/EVM",
              label: "Injected [BLA-EVM-SHIELD] CBOR metadata & zero-padding trap",
              strength: "high",
            },
            fileRef
          );
          if (res.stats.paddingTrimmed >= 1024 * 1024) {
            collector.addIntensityVote("bankrupt", 32, `EVM padding bloat (${res.stats.paddingTrimmed} bytes)`);
          } else if (res.stats.paddingTrimmed >= 16 * 1024) {
            collector.addIntensityVote("maximum", 26, `EVM padding bloat (${res.stats.paddingTrimmed} bytes)`);
          }
        }
      } catch {
        // ignore
      }
      return "Ethereum / EVM Smart Contract Bytecode";
    }
    case "pcap-capture": {
      try {
        const res = unblaPcap(buf);
        const decoys = res.stats.removedDecoys ?? 0;
        const flood = res.stats.removedFlood ?? 0;
        if (decoys > 0 || flood > 0) {
          collector.add(
            {
              id: "pcap-decoys",
              category: "Network/PCAP",
              label: "Injected [BLA-PCAP-SHIELD] decoy frames & DNS answer flood traps",
              strength: "high",
              count: decoys + flood,
            },
            fileRef
          );
          if (decoys >= 60 || flood >= 120) {
            collector.addIntensityVote("bankrupt", 32, `PCAP flood saturation (${decoys} decoys, ${flood} flood frames)`);
          } else if (decoys >= 16 || flood >= 32) {
            collector.addIntensityVote("maximum", 26, `PCAP decoy volume (${decoys} decoys, ${flood} flood frames)`);
          }
        }
      } catch {
        // ignore
      }
      return "Network Packet Capture (PCAP / PCAPNG)";
    }
    case "gpu-ptx": {
      try {
        const text = buf.toString("utf8");
        const res = unblaGpuPtx(text);
        if (res.stats.trailerTrimmed || res.stats.bytesAfter < res.stats.bytesBefore) {
          collector.add(
            {
              id: "ptx-tarpit",
              category: "GPU/PTX",
              label: "Injected [BLA-PTX-SHIELD] comments & bla_tarpit_kernel_* kernels",
              strength: "high",
            },
            fileRef
          );
          const kernelMatches = text.match(/\.entry\s+bla_tarpit_kernel_/g)?.length ?? 0;
          if (kernelMatches >= 80) {
            collector.addIntensityVote("bankrupt", 32, `PTX injected ${kernelMatches} tarpit kernels (bankrupt=128)`);
          } else if (kernelMatches >= 32) {
            collector.addIntensityVote("maximum", 26, `PTX injected ${kernelMatches} tarpit kernels (maximum=48)`);
          } else if (kernelMatches > 0) {
            collector.addIntensityRangeVote(["stealth", "balanced"], 16, `PTX injected ${kernelMatches} tarpit kernels (stealth/balanced=16)`);
          }
        }
      } catch {
        // ignore
      }
      return "NVIDIA CUDA PTX Kernel";
    }
    case "firmware-uf2": {
      try {
        const res = unblaUf2Firmware(buf);
        if (res.stats.removedDecoys > 0) {
          collector.add(
            {
              id: "uf2-decoys",
              category: "Firmware/UF2",
              label: "Injected [BLA-UF2-SHIELD] non-main-flash decoy blocks",
              strength: "high",
              count: res.stats.removedDecoys,
            },
            fileRef
          );
        }
      } catch {
        // ignore
      }
      return "Embedded UF2 Firmware Image";
    }
    default:
      return path.extname(fullPath).toLowerCase() === ".json"
        ? "JSON Data / Config"
        : "Generic File / Binary";
  }
}

interface PackageMetaSummary {
  readonly name: string | null;
  readonly isElectron: boolean;
}

function classifyDirectoryAppType(
  absDir: string,
  relFiles: readonly string[],
  formatCounts: Readonly<Record<string, number>>,
  pkgMeta: PackageMetaSummary | null,
  detectedSubTypes: readonly string[]
): string {
  const hasAsar = (formatCounts.asar ?? 0) > 0;
  const hasFuses = detectedSubTypes.some((s) => s.includes("Electron V1 Fuses")) || (formatCounts.fuses ?? 0) > 0;
  const hasApk =
    (formatCounts["android-apk"] ?? 0) > 0 ||
    (formatCounts["android-dex"] ?? 0) > 0 ||
    relFiles.some((r) => path.posix.basename(r) === "AndroidManifest.xml");
  const hasJs = (formatCounts.js ?? 0) > 0;
  const hasTs = relFiles.some((r) => /\.(?:ts|tsx|mts|cts)$/i.test(r) && !/\.d\.[cm]?ts$/i.test(r));
  const hasWasm = (formatCounts.wasm ?? 0) > 0;
  const hasPy = (formatCounts.python ?? 0) > 0 || (formatCounts.pyc ?? 0) > 0;
  const hasHtml = (formatCounts["html-bundle"] ?? 0) > 0;
  const hasNative = (formatCounts.native ?? 0) > 0;
  const hasModels = (formatCounts.safetensors ?? 0) > 0 || (formatCounts.gguf ?? 0) > 0;
  const pkgLabel = pkgMeta?.name ? ` (${pkgMeta.name})` : "";

  if (hasAsar || hasFuses || pkgMeta?.isElectron) {
    return `Electron Desktop Application${pkgLabel}`;
  }
  if (hasApk) {
    return "Android Application / Unpacked APK";
  }
  const poly: string[] = [];
  if (hasJs || hasTs) poly.push(hasTs ? "TypeScript" : "Node.js/JS");
  if (hasWasm) poly.push("WebAssembly");
  if (hasPy) poly.push("Python");
  if (hasNative) poly.push("Native");
  if (hasHtml) poly.push("HTML");

  if (poly.length >= 2) {
    return `Polyglot ${poly.join(" + ")} Application${pkgLabel}`;
  }
  if (hasTs) return `TypeScript / Node.js Project${pkgLabel}`;
  if (hasJs) return `Node.js / JavaScript Application${pkgLabel}`;
  if (hasPy) return "Python Application / Package";
  if (hasWasm) return "WebAssembly Module Bundle";
  if (hasNative) return "Native Binary Bundle";
  if (hasHtml) return "Web / HTML Bundle Application";
  if (hasModels) return "AI/ML Model Bundle";
  if ((formatCounts.sqlite ?? 0) > 0) return "SQLite Data Bundle";
  return `Project Directory (${path.basename(absDir)})`;
}

function finalizeReport(
  target: string,
  kind: "file" | "directory",
  appType: string,
  formatCounts: Record<string, number>,
  filesScanned: number,
  collector: FindingCollector
): BlaDetectionReport {
  const hardening = collector.toArray();
  const activeSignals = hardening.filter((h) => h.strength !== "info");
  const hasHigh = activeSignals.some((h) => h.strength === "high") || collector.companions.size > 0;
  const detected = activeSignals.length > 0 || collector.companions.size > 0;
  const confidence = !detected ? "none" : hasHigh ? "high" : "medium";
  const intensity = collector.estimateIntensity(detected);

  return {
    target,
    kind,
    detected,
    confidence,
    intensity,
    appType,
    formats: formatCounts,
    hardening,
    companions: [...collector.companions],
    summary: {
      filesScanned,
      blaAffectedFiles: collector.affectedFiles.size,
      hardeningCount: hardening.length,
    },
  };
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

/**
 * Inspect a single buffer/file read-only for BLA hardening & scramble patterns.
 */
export function detectBlaFile(filePath: string, buf: Buffer = fs.readFileSync(filePath)): BlaDetectionReport {
  const absPath = path.resolve(filePath);
  const collector = new FindingCollector();
  const base = path.basename(absPath);
  const fmt = detectUnblaFormat(absPath, buf);

  let appType: string;
  if (BLA_META_FILES.has(base)) {
    collector.addCompanion(base);
    if (base === ".bla-manifest.json" || base === "bla-harden-summary.json") {
      collector.inspectManifestJson(buf.toString("utf8"), base);
    }
    collector.add(
      {
        id: "bla-companion-meta",
        category: "Companion",
        label: `BLA companion metadata (${base})`,
        strength: "high",
      },
      base
    );
    appType = "BLA Companion Metadata";
  } else if (isBlaCompileHeader(base, buf)) {
    collector.addCompanion(base);
    collector.add(
      {
        id: "bla-compile-header",
        category: "Companion",
        label: `Compile-time BLA overflow/tarpit header (${base})`,
        strength: "high",
      },
      base
    );
    appType = "BLA Compile-Time Shield Header";
  } else {
    appType = inspectSingleFormat(fmt, absPath, buf, collector, base);
  }

  return finalizeReport(absPath, "file", appType, { [fmt]: 1 }, 1, collector);
}

/**
 * Inspect an entire directory/project read-only for BLA companions, hardening, and app type.
 */
export function detectBlaDirectory(dirPath: string, options: DetectOptions = {}): BlaDetectionReport {
  const absDir = path.resolve(dirPath);
  const collector = new FindingCollector();
  const relFiles: string[] = [];
  const residueFound: string[] = [];
  const excludeMatchers = compileExcludeMatchers(options.exclude);

  function walk(relBase = ""): void {
    for (const ent of fs.readdirSync(path.join(absDir, relBase), { withFileTypes: true })) {
      const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
      if (excludeMatchers.some((re) => re.test(rel.replace(/\\/g, "/")))) continue;
      if (ent.isDirectory()) {
        if (BLA_RESIDUE_DIRS.has(ent.name)) {
          residueFound.push(rel);
          continue;
        }
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(rel);
      } else if (ent.isFile()) {
        relFiles.push(rel);
      }
    }
  }
  walk();

  if (residueFound.length > 0) {
    collector.add(
      {
        id: "bla-state-residue-dirs",
        category: "Companion",
        label: "BLA hardened/state working directories present",
        strength: "high",
        details: residueFound.join(", "),
      },
      residueFound[0] ?? null
    );
  }

  const formatCounts: Record<string, number> = {};
  const detectedSubTypes: string[] = [];
  let pkgMeta: PackageMetaSummary | null = null;

  for (const rel of relFiles) {
    const base = path.posix.basename(rel);
    const full = path.join(absDir, rel);
    const buf = fs.readFileSync(full);
    const fmt = detectUnblaFormat(full, buf);
    const fmtKey = fmt === "unknown" ? path.extname(base).slice(1).toLowerCase() || "unknown" : fmt;
    formatCounts[fmtKey] = (formatCounts[fmtKey] ?? 0) + 1;

    if (base === "package.json" && !rel.includes("/")) {
      try {
        const pkg = JSON.parse(buf.toString("utf8")) as Record<string, unknown>;
        const deps = {
          ...((pkg.dependencies && typeof pkg.dependencies === "object" ? pkg.dependencies : {}) as Record<string, unknown>),
          ...((pkg.devDependencies && typeof pkg.devDependencies === "object" ? pkg.devDependencies : {}) as Record<string, unknown>),
        };
        pkgMeta = { name: typeof pkg.name === "string" ? pkg.name : null, isElectron: Boolean(deps.electron) };
      } catch {
        // ignore invalid package.json
      }
    }

    if (base === "seal.json") {
      try {
        const seal = JSON.parse(buf.toString("utf8")) as Record<string, unknown>;
        const schema = typeof seal.schema === "string" ? seal.schema : null;
        const notes = typeof seal.notes === "string" ? seal.notes : null;
        if ((schema && schema.startsWith("bla-")) || (notes && /\bBLA\b/i.test(notes))) {
          collector.addCompanion(rel);
          collector.add(
            {
              id: "bla-seal-metadata",
              category: "Companion",
              label: `BLA sidecar/runtime seal metadata (${rel})`,
              strength: "high",
              details: schema ?? "seal.json",
            },
            rel
          );
          continue;
        }
      } catch {
        // ignore
      }
    }

    if (
      BLA_META_FILES.has(base) ||
      rel === ".bla/sidecar.v1.json" ||
      rel === "lib/arm64-v8a/libbla_enclave_jni.so" ||
      base.endsWith(".bunfs-snapshot") ||
      /^(?:enclave\/(?:hardware-tee-bridge\.js|shards\/)|enclave-shards\/|assets\/(?:bla-shield|enclave)\/)/i.test(rel)
    ) {
      if (base === ".bla-manifest.json" || base === "bla-harden-summary.json") {
        collector.inspectManifestJson(buf.toString("utf8"), rel);
      }
      collector.addCompanion(rel);
      collector.add(
        {
          id: "bla-companion-artifacts",
          category: "Companion",
          label: "BLA companion manifests, sidecars, snapshots or enclave shards",
          strength: "high",
          details: rel,
        },
        rel
      );
      continue;
    }

    if (isBlaCompileHeader(base, buf)) {
      collector.addCompanion(rel);
      collector.add(
        {
          id: "bla-compile-header",
          category: "Companion",
          label: `Compile-time BLA overflow/tarpit headers (${base})`,
          strength: "high",
        },
        rel
      );
      continue;
    }

    if (fmt === "unknown" && /\.(?:c|cc|cpp|h|hpp|rs)$/i.test(rel)) {
      const txt = buf.toString("utf8");
      if (
        /^[ \t]*#[ \t]*include[ \t]*["<](?:\.\.?\/)*bla_shield\.h[">]/m.test(txt) ||
        /^[ \t]*(?:pub[ \t]+)?mod[ \t]+bla_shield[ \t]*;/m.test(txt)
      ) {
        collector.add(
          {
            id: "source-bla-header-include",
            category: "Native/Source",
            label: "Source files referencing bla_shield header/module",
            strength: "high",
          },
          rel
        );
      }
      continue;
    }

    const sub = inspectSingleFormat(fmt, full, buf, collector, rel);
    if (sub) detectedSubTypes.push(sub);
  }

  const appType = classifyDirectoryAppType(absDir, relFiles, formatCounts, pkgMeta, detectedSubTypes);
  return finalizeReport(absDir, "directory", appType, formatCounts, relFiles.length, collector);
}

/**
 * Detect BLA hardening/scrambles and app type for any file, binary, archive, or project directory.
 */
export function detectBlaTarget(targetPath: string, options: DetectOptions = {}): BlaDetectionReport {
  const absPath = path.resolve(targetPath);
  const stat = fs.statSync(absPath);
  if (stat.isDirectory()) return detectBlaDirectory(absPath, options);
  return detectBlaFile(absPath);
}

/**
 * Format a detection report into readable CLI text with bulleted scrambles & hardening list.
 */
export function formatDetectionReportText(report: BlaDetectionReport): string {
  const lines: string[] = [];
  const status = report.detected
    ? `BLA-ED (confidence: ${report.confidence})`
    : "NOT BLA-ED (confidence: none)";
  const fmtStr = Object.entries(report.formats)
    .map(([k, v]) => `${k} (${v})`)
    .join(", ");
  const intensityStr = report.detected
    ? `${report.intensity.level} (confidence: ${report.intensity.confidence}${report.intensity.basis.length > 0 ? `; ${report.intensity.basis.slice(0, 2).join(" | ")}` : ""})`
    : "none";

  lines.push(`Target: ${report.target}`);
  lines.push(`Status: ${status}`);
  lines.push(`Intensity: ${intensityStr}`);
  lines.push(`App Type: ${report.appType}`);
  lines.push(`Format(s): ${fmtStr || "unknown"}`);
  lines.push(`Files Scanned: ${report.summary.filesScanned} (${report.summary.blaAffectedFiles} BLA-affected)`);
  lines.push("");
  lines.push("Detected Scrambles & Hardening:");
  if (report.hardening.length === 0) {
    lines.push("- None detected");
  } else {
    for (const h of report.hardening) {
      const suffix = h.details ? ` (${h.details})` : h.count > 1 ? ` (x${h.count})` : "";
      lines.push(`- [${h.category}] ${h.label}${suffix}`);
    }
  }
  return lines.join("\n");
}
