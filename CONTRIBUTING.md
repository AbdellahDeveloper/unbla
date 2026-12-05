# Contributing to UNBLA (`unbla`)

Thank you for contributing to static de-hardening, detection, and inverse analysis tooling for BLA-protected artifacts.

## Development Workflow

```bash
# Install Node.js dependencies (Node ^22.23.4 || >=24.0.0) and ensure Python 3 is installed
npm install

# Type-check & compile TypeScript to dist/
npm run typecheck
npm run build

# Optional: rebuild baseline & BLA-hardened test fixtures (requires sibling ../bla built)
node tests/build-fixtures.mjs
node tests/apply-bla.mjs

# Run the full unit, equivalence, and extended format test suites (rebuilds dist/ first)
npm test

# Run the CLI end-to-end integration tests (including --detect across clean & hardened targets)
node local-cli-test/try-cli.mjs

# Optional: run the CrackMe v6 / v7 / v9 benchmark (requires ../bla/challenge)
node local-cli-test/crackme-bench/test-crackmes.mjs
```

## Architecture Guidelines

1. **Preserve Target Semantics**: Every inverse pass must be verified against executed outputs (`execOk`, `matchesBaseline`, `PRAGMA integrity_check`, SHA-256 tensor payload equality, or structural container validation), never just byte-size reduction.
2. **General Inverse Logic Only**: Write format-level and AST/bytecode/dataflow inverses that generalize across arbitrary BLA seeds and real applications — never hardcode fixture keys or CrackMe-specific identifiers.
3. **Read-Only Triage First**: Changes to `src/core/detect.ts` or `src/core/bla-detector.ts` (`--detect`) must never write or mutate target files on disk and must avoid false positives on clean user code.
4. **Strict TypeScript Hygiene**: Keep `npm run typecheck` (`strict: true`, `noUncheckedIndexedAccess: true`, `verbatimModuleSyntax: true`) passing with zero explicit `any`.
4. **Sequential Test Execution**: `tests/run-all.mjs`, `tests/apply-and-run-extended.mjs`, and `local-cli-test/try-cli.mjs` share `tests/work/`. Run them sequentially rather than concurrently.
5. **Respect Cryptographic Boundaries**: One-way keyed operations (e.g., server secrets or irreversible BLA one-way identifier hashing) cannot be inverted statically; `--polish` and `--preserve-self-hashes` must remain strictly honest about canonicalization vs. original recovery.
