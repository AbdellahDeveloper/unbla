import type * as t from "@babel/types";

export type UnblaFormat =
  | "js"
  | "ts-decl"
  | "html-bundle"
  | "sourcemap"
  | "asar"
  | "fuses"
  | "native"
  | "dotnet-managed"
  | "wasm"
  | "python"
  | "pyc"
  | "sqlite"
  | "safetensors"
  | "gguf"
  | "android-apk"
  | "android-dex"
  | "archive-zip"
  | "il2cpp-metadata"
  | "apple-plist"
  | "jvm-class"
  | "erlang-beam"
  | "evm-bytecode"
  | "pcap-capture"
  | "gpu-ptx"
  | "firmware-uf2"
  | "unknown";

export type PrimitiveValue = string | number | boolean | bigint | null | undefined;

export type EvalResult<T = unknown> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false };

export type JsStrategyMode = "naive" | "static" | "hybrid";
export type NativeStrategyMode = "eof" | "structural";
export type WasmStrategyMode = "W-1-boundary" | "W-2-symbolic";
export type PythonStrategyMode = "Py-1-naive" | "Py-2-ast-dataflow";

export interface AstEvaluator {
  readonly name: string;
  evalAst(
    node: t.Node | null | undefined,
    env?: Record<string, unknown>
  ): EvalResult<unknown>;
  evalSnippet(
    codeSnippet: string,
    env?: Record<string, unknown>
  ): EvalResult<unknown>;
}

export interface BlaJsHarness {
  readonly harnessNames: Set<string>;
  readonly selfSealFnNames: Set<string>;
  readonly stepperFnNames: Set<string>;
  readonly corpusName: string | null;
  readonly corpusFnName: string | null;
  readonly corpusDigestVarName: string | null;
  readonly stateRingVarName: string | null;
  readonly shadowHeapVarName: string | null;
  readonly latchPropName: string | null;
  readonly latchInitPair: readonly [number, number] | null;
  readonly runtimeSeedVarName: string | null;
  readonly runtimeSeedHasEntropy: boolean;
  readonly runtimeEpochAliasName: string | null;
  readonly integrityDigestVarName: string | null;
  readonly matrixVarName: string | null;
}

export interface JsPolishStats {
  readonly commentsStripped: number;
  readonly arrowsSimplified: number;
  readonly localsNormalized: number;
}

export interface JsPolishOptions {
  readonly filename?: string;
}

export interface JsRecoverOptions {
  readonly filename?: string;
  readonly polish?: boolean;
  readonly polishOptions?: JsPolishOptions;
  readonly canonicalizePanelDerive?: boolean;
  readonly panelDeriveMap?: Map<string, string>;
  readonly vmTimeoutMs?: number;
}

export interface JsDiagnostics {
  readonly bytesBefore?: number;
  readonly bytesAfter?: number;
  readonly bindScopesStripped?: number;
  readonly runtimeSeedResolved?: number | null;
  readonly corpusDigestResolved?: number | null;
  readonly latchInvariantByte?: number;
  readonly expressionsFolded?: number;
  readonly mbaSimplified?: number;
  readonly stringsDecoded?: number;
  readonly branchesCleaned?: number;
  readonly removedTopStatements?: number;
  readonly recoveredNames?: number;
  readonly panelDerivesRenamed?: number;
  readonly polishStats?: JsPolishStats | null;
  readonly strippedHoneySourceMap?: boolean;
  readonly removedLines?: number;
  readonly warning?: string;
}

export interface JsRecoveryResult {
  readonly strategy: string;
  readonly code: string;
  readonly diagnostics: JsDiagnostics;
}

export type JsRecoverFn = (source: string, options?: JsRecoverOptions) => JsRecoveryResult;

export interface HtmlBundleOptions {
  readonly strategy?: string;
  readonly polish?: boolean;
  readonly polishOptions?: JsPolishOptions;
  readonly panelDeriveMap?: Map<string, string>;
}

export interface HtmlBundleStats {
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly scriptsRecovered: number;
  readonly scriptsFailed: number;
  readonly bindScopesStripped: number;
  readonly panelDerivesRenamed: number;
}

export interface HtmlBundleResult {
  readonly html: string;
  readonly stats: HtmlBundleStats;
}

export interface SelfHashFoldResult {
  readonly code: string;
  readonly preservedCount: number;
}

export interface AsarIntegrityBlock {
  readonly algorithm: string;
  readonly hash: string;
  readonly blockSize: number;
  readonly blocks: string[];
}

export interface AsarTreeNode {
  readonly files?: Record<string, AsarTreeNode>;
  readonly size?: number;
  readonly offset?: string;
  readonly unpacked?: boolean;
  readonly executable?: boolean;
  readonly link?: string;
  readonly integrity?: AsarIntegrityBlock;
}

export interface AsarFileEntry {
  relativePath: string;
  content: Buffer;
  size?: number;
  unpacked?: boolean;
  executable?: boolean;
  link?: string;
  integrity?: AsarIntegrityBlock;
}

export interface AsarUnpackedResult {
  readonly root: AsarTreeNode;
  readonly files: AsarFileEntry[];
  readonly headerSize: number;
  readonly payloadBase: number;
}

export interface FileHashRecord {
  path: string;
  format?: string;
  modified: boolean;
  bytesBefore: number;
  bytesAfter: number;
  beforeSha256: string;
  afterSha256: string;
}

export interface AsarRecoveryStats {
  readonly totalFilesBefore: number;
  readonly keptFilesAfter: number;
  readonly prunedCount: number;
  readonly prunedSample: ReadonlyArray<{ readonly path: string; readonly reason: string }>;
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly selfHashesPreserved: number;
  readonly memberStats: ReadonlyArray<{
    path: string;
    bytesBefore: number;
    bytesAfter: number;
    selfHashesPreserved?: number;
    diagnostics?: JsDiagnostics;
  }>;
  readonly fileHashes: FileHashRecord[];
}

export interface AsarRecoveryOptions {
  readonly polish?: boolean;
  readonly preserveSelfHashes?: boolean;
}

export interface ElectronFuseBlock {
  readonly offset: number;
  readonly version: number;
  readonly count: number;
  readonly kind: "bla-decoy-sentinel" | "real-fuse-wire";
  readonly rawAscii: string;
  readonly fuseDetails: Record<string, string>;
}

export interface ElectronFusesOptions {
  readonly resetRealPolicy?: string | null;
  readonly stripDecoySentinels?: boolean;
}

export interface ElectronFusesResult {
  readonly buffer: Buffer;
  readonly blocks: ElectronFuseBlock[];
  readonly decoyCount: number;
  readonly realCount: number;
  readonly limitation: string;
}

export interface WasmRecoveryOptions {
  readonly strategy?: WasmStrategyMode;
  readonly renameHints?: Readonly<Record<string, string>>;
}

export interface WasmStats {
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly removedCustomSections: string[];
  readonly removedDecoyExports: number;
  readonly renamedExportsRecovered: number;
  readonly strippedFlowerBlocks: number;
  readonly totalExportsBefore: number;
  readonly totalExportsAfter: number;
}

export interface NativeStats {
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly bytesRemoved?: number;
  readonly matchedMarker?: string | null;
  readonly actions?: string[];
  readonly note?: string;
}

export interface NativeRecoveryResult {
  readonly format: string;
  readonly strategy: string;
  readonly buffer: Buffer;
  readonly stats: NativeStats;
}

export interface PythonDiagnostics {
  readonly stringsDecoded?: number;
  readonly wovenStatementsRemoved?: number;
  readonly builtinsAliasesStripped?: string[];
  readonly decoderFunctionRemoved?: string | null;
  readonly sidecarHooks?: number;
  readonly chaffMarkerHits?: number;
  readonly chaffTupleCount?: number;
  readonly canaryTupleCount?: number;
  readonly decoyFunctions?: number;
  readonly deceptionVars?: number;
  readonly selfSealChecks?: number;
  readonly removedLines?: number;
  readonly warning?: string;
}

export interface PythonSourceResult {
  readonly strategy: string;
  readonly code: string;
  readonly diagnostics: PythonDiagnostics;
}

export interface PycRecoveryStats {
  readonly bytesBefore: number;
  readonly trailingChaffBytesStripped: number;
  readonly removedDecoyCodeObjects: number;
  readonly removedSidecarConsts: number;
  readonly bytesAfter: number;
}

export interface SqliteRecoveryStats {
  readonly dropped: Array<{ readonly type: "table" | "view"; readonly name: string }>;
  readonly integrityCheck: unknown;
  readonly remainingSchema: Array<{ readonly type: string; readonly name: string }>;
  readonly bytesBefore: number;
  readonly bytesAfter: number;
}

export interface SafetensorsResult {
  readonly buffer: Buffer;
  readonly tensorDataRegion: Buffer;
  readonly stats: {
    readonly removedMetadataKeys: string[];
    readonly removedTensorProps: string[];
    readonly bytesBefore: number;
    readonly bytesAfter: number;
  };
}

export interface GgufResult {
  readonly buffer: Buffer;
  readonly tensorDataRegion: Buffer;
  readonly stats: {
    readonly removedKeys: string[];
    readonly kvBefore: number;
    readonly kvAfter: number;
    readonly bytesBefore: number;
    readonly bytesAfter: number;
  };
}

export interface DexStats {
  readonly bytesBefore: number;
  readonly bytesAfter: number;
  readonly trailerStrippedBytes: number;
  readonly sidecarStringsStripped: number;
  readonly isDecoyMultidex?: true;
}

export interface DirectoryRecoveryOptions {
  readonly strategy?: string;
  readonly polish?: boolean;
  readonly preserveSelfHashes?: boolean;
  readonly pruneHeaders?: boolean;
  readonly hashManifestPath?: string | null;
  readonly exclude?: readonly string[];
  readonly renameHints?: Readonly<Record<string, string>>;
}

export interface BufferPassResult<TStats extends Record<string, unknown> = Record<string, unknown>> {
  readonly format?: string;
  readonly buffer: Buffer;
  readonly stats: TStats;
}

export type FindingStrength = "high" | "medium" | "info";
export type DetectionConfidence = "high" | "medium" | "none";
export type BlaIntensityLevel = "stealth" | "balanced" | "maximum" | "bankrupt" | "unknown" | "none";
export type BlaIntensityConfidence = "exact" | "high" | "medium" | "low" | "none";

export interface BlaIntensityEstimate {
  readonly level: BlaIntensityLevel;
  readonly confidence: BlaIntensityConfidence;
  readonly basis: readonly string[];
}

export interface HardeningFindingInput {
  readonly id: string;
  readonly category: string;
  readonly label: string;
  readonly strength?: FindingStrength;
  readonly count?: number;
  readonly details?: string;
}

export interface HardeningFinding {
  readonly id: string;
  readonly category: string;
  readonly label: string;
  readonly strength: FindingStrength;
  readonly count: number;
  readonly details?: string;
  readonly files?: string[];
}

export interface BlaDetectionReport {
  readonly target: string;
  readonly kind: "file" | "directory";
  readonly detected: boolean;
  readonly confidence: DetectionConfidence;
  readonly intensity: BlaIntensityEstimate;
  readonly appType: string;
  readonly formats: Record<string, number>;
  readonly hardening: HardeningFinding[];
  readonly companions: string[];
  readonly summary: {
    readonly filesScanned: number;
    readonly blaAffectedFiles: number;
    readonly hardeningCount: number;
  };
}

export interface DetectOptions {
  readonly exclude?: readonly string[];
}
