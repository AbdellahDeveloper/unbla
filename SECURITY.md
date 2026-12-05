# Security Policy

## Scope

UNBLA (`unbla`) parses untrusted binary containers, ASTs, bytecode, archives, and databases during `--detect` inspection and recovery passes. We take parser safety, sandbox isolation, and non-destructive analysis seriously.

## Threat Model for Parsers & Evaluators

- Pure AST expression evaluation (`evalAstPure`, `HybridVmEvaluator`) and Python AST decoder evaluation (`py_unbla.py` `SAFE_DECODER_BUILTINS`) must never grant arbitrary filesystem, network, or shell execution to obfuscated inputs being analyzed.
- Read-only triage (`--detect`) must never write, overwrite, or trigger SQLite virtual-column eval traps on inspected databases.

## Reporting a Vulnerability

If you discover:

1. Arbitrary code execution triggered through crafted JavaScript, Python, `.pyc`, WASM, or binary inputs during `unbla` recovery or `--detect` inspection,
2. Out-of-bounds buffer reads, infinite loops, or crashes in ASAR, ZIP/APK, DEX, ELF/PE/Mach-O, GGUF, Safetensors, JVM, BEAM, EVM, PCAP, or UF2 parsers, or
3. Any silent semantic corruption or missing self-hash / sidecar validation failure,

please open a GitHub security advisory or issue with a minimal reproducible test case.
