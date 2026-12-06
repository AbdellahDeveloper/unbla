<div align="center">

<h1>UNBLA</h1>

<h3><strong>Detect. Unweave. Recover. Static Counter-Analysis Against BLA Hardening.</strong></h3>

<p>
<strong>Open-source static detection, de-hardening, and inverse recovery toolkit built to analyze and peel BLA (Blind LLM Agents) shields across JavaScript/TypeScript, Electron ASAR &amp; Fuses, WebAssembly, Python, Native Binaries, SQLite, GGUF/Safetensors, Android APK/DEX, and 15+ secondary formats.</strong>
</p>

[![TypeScript](https://img.shields.io/badge/TypeScript-5.x_Strict-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](tsconfig.json)
[![Node Engine](https://img.shields.io/badge/Node.js-%5E22.23.4%20%7C%7C%20%3E%3D24-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![Python Helper](https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](src/passes/python/py_unbla.py)
[![Format Passes](https://img.shields.io/badge/Formats-25%2B_Supported-0284c7?style=for-the-badge&logo=files&logoColor=white)](#format-coverage)
[![CLI Triage](https://img.shields.io/badge/CLI-Detect_%26_Recover-7c3aed?style=for-the-badge&logo=gnubash&logoColor=white)](#cli-reference)
[![CI Workflow](https://img.shields.io/badge/CI-Multi--OS_Matrix-2563eb?style=for-the-badge&logo=githubactions&logoColor=white)](.github/workflows/ci.yml)

[Quick Start](#quick-start) · [Triage (`--detect`)](#read-only-triage---detect) · [Architecture &amp; Graphs](#architecture-and-pipelines) · [Format Coverage](#format-coverage) · [Verified Benchmarks](#verified-test-and-crackme-results) · [Limits &amp; Honesty](#irreversible-limits-and-honesty) · [Project Docs](AGENTS.md)

</div>

---

> [!IMPORTANT]
> **Authorized Analysis Only:** Use `unbla` only on first-party builds, CTF challenges, or artifacts you have explicit permission to inspect and modify. See [DISCLAIMER.md](DISCLAIMER.md) and [SECURITY.md](SECURITY.md).

<table>
<tr>
<td width="33%" valign="top">

### Hardened by BLA
Protected builds carry AST state rings, shadow heaps, encoded string decoders, structural honey `.map` files, megabytes of custom WASM decoy sections/exports, `.enclave` native sections, Python `.py`/`.pyc` weaves, and SQLite eval-trap virtual columns.

</td>
<td width="33%" valign="top">

### With `unbla --detect`
Inspects any single binary, archive, or project directory read-only — identifying whether the target is BLA-hardened, classifying the application type, and listing exact per-layer scrambles and traps before any edits happen.

</td>
<td width="33%" valign="top">

### Static Inverse Passes
Applies semantic AST/VM folding (`JS-2`/`JS-3`), symbolic WASM dead-block pruning (`W-2`), Python AST/marshal recovery, native PE/ELF/Mach-O structural unlinking (`N-2`), and optional `--preserve-self-hashes` digest folding while verifying runnable parity.

</td>
</tr>
</table>

---

## Quick Start

Requires Node.js `^22.23.4` or `>=24.0.0` (for native `node:sqlite`) and Python `3.12`/`3.13` (for `.py`/`.pyc` passes).

### Instant CLI Usage (`npx`)

```bash
# Run directly from npm (once published)
npx unbla <target-file-or-dir> --detect
npx unbla <input-file-or-dir> -o <output-path> --polish

# Or run directly from GitHub without installing globally
npx github:AbdellahDeveloper/unbla <target-file-or-dir> --detect

# Or install globally
npm install -g unbla
unbla <target-file-or-dir> --detect
```

### Build From Source

```bash
npm install
npm run typecheck
npm run build
```

### 1. Read-Only Detection (`--detect`)

Scan any binary, container, script, or project directory without writing files:

```bash
# Human-readable triage report
node dist/cli.js <target-file-or-dir> --detect

# Structured JSON report (with optional directory globs excluded)
node dist/cli.js <target-dir> --detect --json --exclude "dist-vendor/**"
```

Example output on CrackMe v9 (`local-cli-test/crackme-bench/v9-hardened`):

```text
Target: ...\local-cli-test\crackme-bench\v9-hardened
Status: BLA-ED (confidence: high)
Intensity: bankrupt (confidence: high; WASM interface exhaustion (250 decoy export(s), max name 12024B) | JS shadowHeap has 64 slots (bankrupt=64))
App Type: Polyglot Node.js/JS + WebAssembly + Python + HTML Application
Format(s): wasm (1), js (1), html-bundle (1), python (1), json (1)
Files Scanned: 5 (5 BLA-affected)

Detected Scrambles & Hardening:
- [WASM] Enclave / sidecar / honey custom sections (name, bla.enclave.manifest, enclave.attestation.0, enclave.attestation.1, enc...)
- [WASM] Enclave decoy export alias flood (enclave_export_* / canary_export_*) (x250)
- [WASM] Obfuscated WASM export names (ops_<4hex>_*) (x9)
- [JS] Sidecar integrity verification preamble
- [JS] Inline structural honey sourceMappingURL payload
- [JS] Cognitive armor / synthetic decoy comments (x2)
- [JS] Runtime control-flow harness & state ring guards (shadow-heap, containment-corpus, entropy-runtime-seed, slot-steppers)
- [JS] Self-seal / anti-debug / inspector integrity check (x2)
- [JS] Decoy manifests, telemetry logs & canary honeypot probes (132 hits across 2 files)
- [JS] Frame-seed / runtime-epoch opaque predicates & dead branches (12 frame-seed binding(s), 0 opaque branch(es))
- [JS] Encrypted / nibble / XOR encoded string decoders (3 hits across 2 files)
- [JS] One-way PRNG symbol/identifier scrambling (115 hits across 2 files)
- [Python] Honey chaff diagnostic templates & canary constants (x23)
- [Python] AST-woven slot mutations, opaque predicates & tarpit decoys (63 woven stmt(s), 20 decoy fn(s))
- [Companion] BLA sidecar/runtime seal metadata (seal.json) (bla-crackme-v9-runtime-seal/v1)
```

### 2. Single-File & Directory De-Hardening

```bash
# Recover a single JS/TS/WASM/Python/Native/ASAR/SQLite/APK artifact
node dist/cli.js app.asar -o app.clean.asar --polish

# Recover an entire project directory (threads WASM export hints from JS glue automatically)
node dist/cli.js ./hardened-project -o ./recovered-project --polish --preserve-self-hashes

# Strip compile-time bla_shield.{h,rs,go} overflow headers and write a SHA-256 manifest
node dist/cli.js ./hardened-project -o ./recovered-project --prune-headers --hash-manifest ./manifest.json
```

---

## Architecture and Pipelines

### End-to-End Detection & Recovery Flow

```mermaid
flowchart LR
  IN["Input Target\n(File / Binary / Archive / Directory)"] --> DET{"detectUnblaFormat\n(Magic Bytes + Extension)"}
  DET -->|"--detect (read-only)"| TRI["bla-detector.ts\n(App Type + Per-Layer Hardening List)"]
  DET -->|"Directory Mode"| DIR["project/directory.ts\nPrune Companions, Shards & Honey Maps"]
  DET -->|"Single Artifact"| PASS["Domain Inverse Pass\n(JS / WASM / Python / Native / Electron / Data)"]
  DIR --> HINTS["1. Extract JS WASM ops_ Hints\n2. Recover JS & HTML First"]
  HINTS --> OTHER["3. Recover WASM, ASAR, Python, Native, Containers"]
  OTHER --> SH["4. Optional --preserve-self-hashes\n& --hash-manifest"]
  PASS --> POL["Optional --polish & Parity Output"]
  SH --> POL
```

### JavaScript AST & Hybrid VM Pipeline (`src/passes/js/`)

```mermaid
flowchart TD
  SRC["Hardened JS / TS / Inline HTML Script"] --> BS["Strip BLA_BIND_SCOPE_CHECK / bla-bind-scope/v1"]
  BS --> CM["Strip Honey SourceMap Comments & Collect Harness Symbols"]
  CM --> SEED["Resolve Containment Corpus, Runtime Seed & Frame-Seed Perturbations"]
  SEED --> FOLD{"Evaluation Strategy"}
  FOLD -->|"--strategy naive"| J1["JS-1 Naive Line Strip\n(Demonstrates Breakage)"]
  FOLD -->|"--strategy static"| J2["JS-2 Pure AST Evaluator\n(evalAstPure across Perturbations)"]
  FOLD -->|"default (hybrid)"| J3["JS-3 Hybrid AST + Sandboxed node:vm\n+ MBA & Stage-2 String Pool Recovery"]
  J2 --> CF["Unwrap Dead Branches, Steppers & SCC Tree-Shake"]
  J3 --> CF
  CF --> J4["Optional JS-4 --polish\n(_blaPd_* Canonicalization, Comment Strip, PRNG Local Normalization)"]
```

### WebAssembly Symbolic Recovery (`src/passes/wasm/wasm.ts`)

```mermaid
flowchart LR
  W["Hardened .wasm"] --> SEC["Prune Custom Sections\n(bla.*, enclave.attestation.*, pkg.manifest.*, honey name)"]
  SEC --> EXP["Drop enclave_export_* & canary_export_* Floods"]
  EXP --> REN["Apply Cross-Module JS ops_<4hex>_* Export Hints"]
  REN --> OPC{"Code Body Strategy"}
  OPC -->|"--strategy boundary"| W1["W-1 Boundary Flower Stripper"]
  OPC -->|"default (symbolic)"| W2["W-2 Full Instruction Walker & Stack Evaluator\n(Supports SIMD 0xfd, Atomics 0xfe, Reftypes)"]
  W1 --> OUT["Valid Reduced .wasm"]
  W2 --> OUT
```

---

## Format Coverage

All inverse passes live under domain-grouped directories in `src/passes/`:

| Group | Modules | Supported Targets | Inverse Capabilities |
| :--- | :--- | :--- | :--- |
| **JS / HTML / Self-Hash** | `src/passes/js/` | `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.html` | Harness resolution, frame-seed/MBA folding, Stage-2 string decoding, SCC tree-shaking, `softFold` sidecars, `--polish`, `--preserve-self-hashes`, WASM `ops_*` hint harvesting |
| **Electron** | `src/passes/electron/` | `.asar`, Electron executables & fuse slices | Enclave shard & companion pruning, honey `.map` removal, `unpacked`/`link` preservation, `0x39` decoy fuse sentinel zeroing, optional `--fuse-policy` |
| **WebAssembly** | `src/passes/wasm/` | `.wasm` | Custom enclave/`name` pruning, export alias flood pruning, `ops_<4hex>_*` renaming, `W-1` & `W-2` symbolic dead-block elimination (incl. SIMD/atomics/reftypes) |
| **Python** | `src/passes/python/` | `.py`, `.pyc` (Python 3.12 / 3.13) | Builtins alias unwrapping, hex/XOR string decoding, AST slot/opaque-predicate removal, chaff templates, sidecar hooks, `.pyc` marshal decoy `CodeType` & EOF chaff removal |
| **Native Binaries** | `src/passes/native/` | PE/COFF, ELF32/ELF64, Mach-O, Bun standalone | `N-1` EOF signature trailer carving, `N-2` PE `.enclave`/`.go.buildinfo`/`.isolate` + RTTI slack cleaning, ELF sectionless `PT_LOAD` & relocated header repair, Bun decoy trailer removal, fuse decoy cleanup |
| **Data & Models** | `src/passes/data/` | `.sqlite`/`.sqlite3`/`.db`, `.safetensors`, `.gguf` | SQLite honey schema & `enclave_unseal_payload` eval-trap removal + `VACUUM`; Safetensors/GGUF `enclave.*`/`bla.*` stripping with bit-exact tensor weights |
| **Mobile & Containers** | `src/passes/containers/` | `.apk`, `.zip`, `.dex`, `global-metadata.dat`, `.plist`, `.entitlements`, `.mobileprovision` | Decoy asset/JNI `.so`/multidex pruning, `[BLA-DEX-SHIELD-V1]` + `bla.sidecar.v1=` string-pool removal with SHA-1/Adler32 rebuild, IL2CPP stripping, XML (`UTF-8`/`UTF-16`) & binary (`bplist00`/`bplist01`) plist key cleaning |
| **Secondary & Firmware** | `src/passes/bytecode-and-media/` | `.exe`/`.dll` (.NET `BSJB`), `.class`, `.beam`, `.evm`, `.pcap`/`.pcapng`, `.ptx`, `.uf2` | P/Invoke trailers, JVM tail CP & attributes, BEAM chunks & canary atoms, EVM CBOR/padding, PCAP DNS floods, PTX tarpit kernels, UF2 decoy blocks |
| **Workspace** | `src/passes/project/` | Project directories | Companion/header pruning (`--prune-headers`), `--exclude <glob>`, ordered JS-before-WASM pass execution, `--hash-manifest` |

---

## CLI Reference

```text
Usage: unbla <input-file-or-dir> [-o <output-path>] [--detect] [--json]
             [--strategy naive|static|hybrid|eof|boundary|symbolic]
             [--polish] [--preserve-self-hashes] [--prune-headers]
             [--hash-manifest <path>] [--exclude <glob>] [--fuse-policy <01..>]
```

| Flag | Description |
| :--- | :--- |
| `-o, --output <path>` | Destination file or directory (defaults to `<input>.unbla...`). |
| `--detect` | Run non-destructive BLA & app-type triage; requires no `-o`. |
| `--json` | Emit machine-readable JSON output for `--detect` or standard runs. |
| `--strategy <name>` | JS: `naive`, `static`, `hybrid` (default); Native: `eof`; WASM: `boundary`, `symbolic` (default); Python: `naive`. |
| `--polish` | Enable `JS-4` readability pass (strip honey comments, canonicalize `_blaPd_*`, simplify local PRNG identifiers). |
| `--preserve-self-hashes` | Fold pure JS self-hash expressions over modified files to pre-`unbla` raw-byte digests. |
| `--prune-headers` | Prune `bla_shield.h`, `bla_shield.rs`, `bla_shield.go` and companion `#include`/`mod` lines in directories. |
| `--hash-manifest <path>` | Write per-file SHA-256 before/after and byte-count manifest JSON. |
| `--exclude <glob>` | Exclude matching relative directory paths during directory recovery or `--detect`. |
| `--fuse-policy <01..>` | Supply replacement bits for authentic Electron V1 fuse wires alongside decoy removal. |

---

## Verified Test and CrackMe Results

All metrics below come directly from post-edit execution of `npm test`, `local-cli-test/try-cli.mjs`, and `local-cli-test/crackme-bench/test-crackmes.mjs`:

### Core & Extended Fixture Suites (`npm test`)

| Target / Pass | Observed Result |
| :--- | :--- |
| **JS (`JS-2-pure-static` & `JS-3-hybrid-vm`)** | `execOk: true`, `matchesBaseline: true`; Stage-2 (`JS-3`) recovers obfuscated plaintext endpoint (`urlPlaintextRecovered: true`, `execOk: true`), while `JS-1-naive` fails baseline parity as expected |
| **JS-4 `--polish`** | `execParity: true`; `math-utils.mjs` (`182,134 B -> 258 B`), `license-core.mjs` (`208,562 B -> 1,515 B`), `pricing.cjs` (`187,521 B -> 739 B`) |
| **Electron ASAR** | Pruned `48,003` decoy/honey entries (`48,007 -> 4` files) cleanly |
| **WebAssembly (`W-2-symbolic`)** | `compute.wasm` reduced `6,882,212 B -> 214 B` (`removedDecoyExports: 250`, `strippedFlowerBlocks: 12`, `parityOk: true`) |
| **Python (`.py` & `.pyc`)** | `engine.py` (`Py-2-ast-dataflow`): `52,123 B -> 1,245 B` (`stringsDecoded: 21`, `wovenStatementsRemoved: 63`, `execOk: true`); `engine.cpython-313.pyc`: `9,616 B -> 2,024 B` (`execMatchesOrig: true`); `pyc-312`: `12,423 B -> 2,024 B` (`removedDecoyCodeObjects: 22`) |
| **Native (PE / ELF32 / ELF64 / Mach-O)** | `go-cli.exe`: `2,487,808 B -> 2,341,376 B` (`exactByteSha256MatchOrig: true`, `execMatchesOrig: true`); `synth-etdyn.so`: `150,432 B -> 592 B` (`validateElf64LayoutOk: true`); `synth-macho`: `1,172,024 B -> 256 B` (`exactShaMatch: true`) |
| **SQLite / Safetensors / GGUF** | Hardened DB eval-trap triggered as expected (`trapTriggeredOnHardened: true`), recovered DB `65,536 B -> 20,480 B` (`integrityCheck: "ok"`); Safetensors & GGUF matched baseline SHA-256 (`exactWholeFileShaMatchOrig: true`) |
| **APK / DEX / IL2CPP / Extended Formats** | Exact SHA-256 recovery verified on `classes.dex`, `global-metadata.dat`, `app.apk`, `app-clr.exe`, `synth-macho`, `Sample.class`, `sample.beam`, `contract.evm`, `capture.pcap`, `kernel.ptx`, `firmware.uf2`; `cleanOk: true` across all 14 extended formats + `--detect` and 29 CLI cases in `try-cli.mjs` |

### CrackMe Arena Benchmark (`node local-cli-test/crackme-bench/test-crackmes.mjs`)

| CrackMe | Before | After `unbla --polish` | Key Recovered Artifacts & Parity |
| :--- | ---: | ---: | :--- |
| **v6** | 7,172,865 B | 7,869 B | `core.wasm` (`6,880,354 -> 98 B`), `vault.cjs` (`164,580 -> 5,868 B`), `panel.html` (`127,931 -> 1,903 B`), `[vault] DENIED` wrong-key behavior intact |
| **v7 (Meridian)** | 763,855 B | 30,809 B | 6 files recovered; CLI `calc` (`1`) and `convert` (`16.09344 km`) verified runnable |
| **v9 (Sovereign)** | 7,253,061 B | 13,315 B | `core.wasm` (`6,883,604 -> 3,496 B`), `license.cjs` (`201,111 -> 7,515 B`), `policy.py` (`41,561 -> 521 B`), `panel.html` (`126,216 -> 1,214 B`), `[license] DENIED` behavior intact |

---

## Irreversible Limits and Honesty

`unbla` performs authentic static analysis rather than magic secret extraction:

1. **Keyed Server-Side Secrets & KDFs**: Static de-hardening exposes clean client logic and removes misleading decoys; it cannot recover secret flags locked behind external server validation or sound cryptographic one-way hashes.
2. **One-Way Identifier Hashes**: Renames hashed via keyed/one-way BLA transforms (`_blaPd_*` / PRNG suffixes) can be cleanly normalized via `--polish`, not restored to original authored source strings without external symbols.
3. **In-Place Overwritten Fuse Policy**: Authentic Electron V1 fuse characters overwritten in place cannot be recovered without an external policy backup unless provided to `--fuse-policy`.
4. **Compiled Native Bloat**: Overflow headers (`bla_shield.{h,rs,go}`) can be pruned from source directories via `--prune-headers`, while bloat already compiled into native text sections requires binary/decompiler-level dead-code elimination beyond structural section removal.

---

## Repository Documentation & Policy

- Architecture & Agent Contracts: [AGENTS.md](AGENTS.md)
- Live Matrix & Measurements: [STATE.md](STATE.md)
- Contribution Guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Legal & Technical Disclaimer: [DISCLAIMER.md](DISCLAIMER.md)
- Security & Parser Threat Model: [SECURITY.md](SECURITY.md)
- CI Pipeline: [.github/workflows/ci.yml](.github/workflows/ci.yml)
