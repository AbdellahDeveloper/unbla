# AGENTS.md — Repository Guide for Coding Agents

This repository contains **UNBLA (`unbla`)**, an open-source static detection, de-hardening, and inverse recovery toolkit built against **BLA (`bla-agents` — Blind LLM Agents)**.

## Project Layout

- `src/cli.ts`: CLI entrypoint compiling to `dist/cli.js` supporting single-file/directory recovery, `--detect` read-only triage, `--json`, `--strategy`, `--polish`, `--preserve-self-hashes`, `--prune-headers`, `--hash-manifest`, `--exclude`, and `--fuse-policy`.
- `src/index.ts`: Public library barrel re-exporting `src/core/types.ts`, core detectors, and all inverse passes (`dist/index.js` + `dist/index.d.ts`).
- `src/core/`:
  - `types.ts`: Strict shared domain unions, diagnostics, detection & recovery interfaces (zero explicit `any`).
  - `detect.ts`: Extension and magic-byte artifact classifier (`js`, `ts-decl`, `html-bundle`, `sourcemap`, `asar`, `fuses`, `native`, `dotnet-managed`, `wasm`, `python`, `pyc`, `sqlite`, `safetensors`, `gguf`, `android-apk`, `android-dex`, `archive-zip`, `il2cpp-metadata`, `apple-plist`, `jvm-class`, `erlang-beam`, `evm-bytecode`, `pcap-capture`, `gpu-ptx`, `firmware-uf2`).
  - `bla-detector.ts`: Non-destructive read-only `--detect` analyzer (`detectBlaTarget`, `detectBlaFile`, `detectBlaDirectory`, `formatDetectionReportText`) classifying app type and enumerating per-layer BLA scrambles and hardening.
- `src/passes/` (strict TypeScript modules organized by target domain, copied assets via `scripts/copy-assets.mjs`):
  - `js/`:
    - `js-ast-shared.ts`: `@babel/parser`/`@babel/traverse`/`@babel/generator` AST utilities, pure evaluator (`evalAstPure`), harness scanner (`analyzeBlaJsHarness`), function-name unwrapper, and top-level SCC tree shaker (`treeShakeTopLevelBla`).
    - `js-pipeline.ts`: Shared JS/TS de-hardening pipeline (`runJsUnblaPipeline`) folding invariant frame seeds, runtime seeds, containment corpus digests, MBA ternaries, Stage-2 string decoders, and dead branches.
    - `js-strategy-naive.ts` (`JS-1`), `js-strategy-static.ts` (`JS-2`), `js-strategy-hybrid.ts` (`JS-3`, default `vm`-backed hybrid strategy).
    - `js-post-polish.ts` (`JS-4`): Strips `BLA_BIND_SCOPE_CHECK`, canonicalizes `_blaPd_*`, strips synthetic decoy comments, simplifies single-expression functions, and normalizes PRNG local identifiers.
    - `html-and-config.ts`: HTML inline `<script>` recovery (`unblaHtmlBundle`) and cross-module WASM `ops_<4hex>_*` hint harvester (`extractWasmExportHintsFromJs`).
    - `self-hash.ts`: Optional `--preserve-self-hashes` solver folding pure SHA-256/MD5/SHA-512 self-hash functions/expressions over modified files to pre-unbla raw digests.
  - `python/`:
    - `python.ts`: Node wrapper invoking `py_unbla.py` (copied to `dist/passes/python/py_unbla.py`).
    - `py_unbla.py`: AST + dataflow source recovery (`Py-1-naive`, `Py-2-ast-dataflow`), read-only inspection (`py-inspect`, `pyc-inspect`), and Python 3.12/3.13 `.pyc` marshal unreferenced-`CodeType` / EOF chaff cleaning (`pyc-recover`).
  - `electron/`:
    - `asar-and-fuses.ts`: ASAR Chromium-Pickle unpacker/repacker (`unblaAsar`, pruning enclave shards, companion manifests, and honey sourcemaps while preserving `unpacked`/`link` entries) and Electron V1 Fuse sentinel sanitizer (`unblaElectronFuses`).
  - `wasm/`:
    - `wasm.ts`: Custom section pruner, `enclave_export_*` alias flood pruner, JS `ops_*` export renaming, `W-1` boundary flower stripper, and `W-2` full symbolic opcode walker supporting SIMD/atomics/reference types.
  - `native/`:
    - `native.ts`: `N-1` EOF signature trailer carver and `N-2` structural unlinker for PE `.enclave` + slack poison, ELF32/ELF64 `.enclave`/`.go.buildinfo`/`.isolate`/sectionless `PT_LOAD`, Mach-O trailers, Bun standalone decoy graphs, and embedded Electron fuse decoys.
  - `containers/`:
    - `containers.ts`: ZIP/APK entry pruner, Android DEX trailer/multidex decoy cleaner (`unblaDex`), Unity IL2CPP `global-metadata.dat` stripper (`unblaIl2cppMetadata`), Apple XML/binary plist cleaner (`unblaApplePlist`).
    - `dex-sidecar.ts`: Standalone Android DEX parser/rebuilder removing sort-last `bla.sidecar.v1=` string-pool entries and recomputing SHA-1/Adler32.
  - `data/`:
    - `data-formats.ts`: SQLite honey table/view & eval-trap remover + `VACUUM` (`unblaSqliteFile`), Safetensors metadata cleaner (`unblaSafetensors`), and GGUF KV layout cleaner (`unblaGguf`).
  - `bytecode-and-media/`:
    - `bytecode-and-media.ts`: `.NET CLR`, JVM `.class`, Erlang `.beam`, EVM bytecode, PCAP/PCAPNG, NVIDIA GPU PTX, and UF2 firmware inverse passes.
  - `project/`:
    - `directory.ts`: Multi-pass project walker (`unblaDirectory`) pruning companions/shards/headers, threading WASM export hints from recovered JS, executing format-matched passes, applying `--preserve-self-hashes`, and emitting optional `--hash-manifest`.
- `tests/`:
  - `build-fixtures.mjs`, `apply-bla.mjs`, `run-all.mjs`, `apply-and-run-extended.mjs`.
- `local-cli-test/`:
  - `try-cli.mjs` (end-to-end CLI suite including `--detect`), `crackme-bench/test-crackmes.mjs` (CrackMe v6/v7/v9), `electron-bench/prepare-asars.mjs`.

## Build & Test Commands

```bash
npm install
npm run typecheck
npm run build
npm test
node local-cli-test/try-cli.mjs
node local-cli-test/crackme-bench/test-crackmes.mjs
```

## Contracts Worth Keeping

1. **Sequential test runs**: Never run `npm test`, `try-cli.mjs`, and `test-crackmes.mjs` concurrently — they write to `tests/work/` and `local-cli-test/`.
2. **Pure AST / Python inspection sandboxing**: Keep `evalAstPure`, `HybridVmEvaluator`, and `py_unbla.py` `SAFE_DECODER_BUILTINS` strictly free of ambient filesystem or process access when folding obfuscated expressions.
3. **Detector precision**: `--detect` must stay read-only (`{ readOnly: true }` for SQLite, in-memory parsing for archives/binaries) and distinguish clean camelCase user code from BLA PRNG identifier patterns.
4. **Document gaps honestly**: Cryptographic KDFs backed by external secrets or one-way hashed identifiers remain irreversible; never claim key recovery where only decoy stripping occurred.
