# UNBLA State of the Project

**Version:** 0.1.0 (`package.json`)  
**Scope:** Static detection (`--detect`), de-hardening, and container/AST/bytecode recovery against **BLA (`bla-agents`)** across 25+ artifact formats and project directories.

## Quick Usage

```bash
# Detect whether an artifact or project directory is BLA-hardened (read-only)
node dist/cli.js <target> --detect

# Recover a single file or entire project directory
node dist/cli.js <input-file-or-dir> -o <output-path> --polish
```

## Format Coverage & Verification Status

All formats below are implemented across `src/core/` and `src/passes/*/` and covered in `tests/run-all.mjs`, `tests/apply-and-run-extended.mjs`, and `local-cli-test/try-cli.mjs`:

| Format | Inverse Pass Module | Primary Mechanisms Reversed | Verified Evidence |
| :--- | :--- | :--- | :--- |
| JavaScript / TypeScript | `src/passes/js/` (`JS-1`..`JS-4`) | State ring/shadow heap/corpus harnesses, `softFold` sidecars, frame-seed & MBA ternaries, IIFE/Stage-2 encrypted strings, `BLA_BIND_SCOPE_CHECK`, `_blaPd_*`, `--polish`, `--preserve-self-hashes` | `JS-2` & `JS-3` & `--polish` `execOk: true`, `matchesBaseline: true` |
| HTML Bundles | `src/passes/js/html-and-config.ts` | Inline executable `<script>` extraction, `bind-scope` stripping, WASM `ops_<4hex>_*` hint harvesting | `try-cli.mjs` + `apply-and-run-extended.mjs` (`panelWindowOut: 124`) |
| Electron ASAR & V1 Fuses | `src/passes/electron/asar-and-fuses.ts` | Enclave shards/companions & `enclave-shards/` pruning, honey `.map` removal, `unpacked`/`link` preservation, `0x39` decoy fuse zeroing | ASAR pruned `48,007 -> 4` files; fuses inspected & sanitized |
| WebAssembly (`.wasm`) | `src/passes/wasm/wasm.ts` | Custom enclave/`name` section pruning, `enclave_export_*` flood removal, cross-module `ops_*` renaming, `W-1` boundary & `W-2` symbolic opcode walker (incl. SIMD/atomics/reftype) | `compute.wasm`: `6,882,212 B -> 214 B` (`strippedFlowerBlocks: 12`, `parityOk: true`); CrackMe v6 `6.88 MB -> 98 B`, v9 `6.88 MB -> 3,496 B` |
| Python (`.py` & `.pyc`) | `src/passes/python/` | Builtins alias stripping, hex/XOR string decoding, AST-woven slot & opaque predicate removal, chaff templates, sidecar hooks, `.pyc` marshal decoy `CodeType` & EOF chaff removal | `Py-2-ast-dataflow` `52,123 B -> 1,245 B` (`execOk: true`), CrackMe v9 `policy.py` `41,561 B -> 521 B`; `pyc313` `9,616 B -> 2,024 B` (`execMatchesOrig: true`) |
| Native PE / ELF / Mach-O / Bun | `src/passes/native/native.ts` | EOF `.dep-v0`/Go buildinf/`0xf5f5dcdc` carving, PE `.enclave`/`.go.buildinfo`/`.isolate` + RTTI slack cleaning, ELF32/ELF64 `.enclave` + relocated `e_phoff`/`.shstrtab` + sectionless `PT_LOAD` unlinking, Bun decoy trailers | PE `2,487,808 B -> 2,341,376 B` (`exactByteSha256MatchOrig: true`); ELF64 `150,432 B -> 592 B` (`validateElf64LayoutOk: true`); Mach-O exact SHA-256 match |
| SQLite 3 | `src/passes/data/data-formats.ts` | Drops honey tables/views & `enclave_unseal_payload` eval-trap virtual columns + `VACUUM` + `PRAGMA integrity_check` | Trap verified on hardened DB; recovered DB `65,536 B -> 20,480 B` (`integrityCheck: "ok"`) |
| Safetensors & GGUF | `src/passes/data/data-formats.ts` | Strips `enclave.*`/`bla.*` KV/metadata & `enclave_*` tensor props while preserving weights bit-for-bit | `exactWholeFileShaMatchOrig: true`, `exactTensorWeightsShaMatchOrig: true` |
| Android APK & DEX | `src/passes/containers/` | Prunes decoy assets/JNI `.so`/multidex decoys; strips `[BLA-DEX-SHIELD-V1]` trailers & `bla.sidecar.v1=` sort-last string-pool entries with SHA-1/Adler32 rebuild | `classes.dex` (`16,804 B -> 140 B`), `app.apk` (`3,784,342 B -> 498 B`), exact SHA-256 match |
| IL2CPP / Apple Plist | `src/passes/containers/containers.ts` | Strips `[BLA-IL2CPP-SHIELD]` trailer; cleans BLA XML (`UTF-8`/`UTF-16`) & binary (`bplist00`/`bplist01`) plist keys | `global-metadata.dat` exact SHA-256 match; `Info.bplist` & `Info.xml.plist` `cleanOk: true` |
| Secondary Formats (`.NET`, JVM, BEAM, EVM, PCAP/PCAPNG, PTX, UF2) | `src/passes/bytecode-and-media/bytecode-and-media.ts` | Strips P/Invoke trailers, JVM tail CP/`BlaEnclaveDelegation`, BEAM canary atoms/chunks, EVM CBOR + padding, PCAP DNS floods, PTX tarpit kernels, UF2 decoy blocks | `exactShaMatch: true` across `.NET`, JVM `.class`, `.beam`, `.evm`, `.pcap`, `.ptx`, `.uf2` |
| Directory Orchestrator & `--detect` | `src/passes/project/directory.ts`, `src/core/bla-detector.ts` | Recursive workspace cleaning, `--prune-headers`, `--exclude`, `--preserve-self-hashes`, `--hash-manifest`, read-only `--detect` triage | `apply-and-run-extended.mjs`, `try-cli.mjs` (all 29 format cases + `--detect`), `test-crackmes.mjs` pass |

## CrackMe Benchmark Snapshot (`local-cli-test/crackme-bench/test-crackmes.mjs`)

| Target | Before (Total Bytes) | After `--polish` (Total Bytes) | Verification Summary |
| :--- | ---: | ---: | :--- |
| CrackMe v6 | 7,172,865 | 7,869 | `core.wasm` `6,880,354 B -> 98 B`, `vault.cjs` `164,580 B -> 5,868 B`, `panel.html` `127,931 B -> 1,903 B`, wrong-key exit parity preserved (`[vault] DENIED`) |
| CrackMe v7 (Meridian) | 763,855 | 30,809 | 6 files cleaned; `calc "sqrt(2)*sin(pi/4)"` -> `1`, `convert 10 mi km` -> `16.09344 km` |
| CrackMe v9 (Sovereign) | 7,253,061 | 13,315 | `core.wasm` `6,883,604 B -> 3,496 B`, `license.cjs` `201,111 B -> 7,515 B`, `policy.py` `41,561 B -> 521 B`, `panel.html` `126,216 B -> 1,214 B`, wrong-key exit parity preserved (`[license] DENIED`) |

## Honest Irreversible Boundaries

- **Keyed Server Secrets & One-Way Hashes**: Cannot statically derive hidden server keys or crack one-way hashed identifier suffixes (`_blaPd_*` canonicalization improves readability rather than guessing pre-images).
- **In-Place Electron V1 Fuse Bits**: Once overwritten by BLA without external metadata, original fuse bit states require supplying `--fuse-policy <01..>`.
- **Already-Compiled Native Binaries**: Overflow headers (`--prune-headers`) and baked-in C/C++/Rust/Go bloat compiled before `unbla` cannot be symbolically un-compiled past structural section/slack/trailer removal.
