import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const README_PATH = path.join(ROOT, "README.md");
const ROOT_HASH = crypto.createHash("sha256").update(ROOT).digest("hex").slice(0, 12);
const BACKUP_PATH = path.join(os.tmpdir(), `unbla-readme-backup-${ROOT_HASH}.md`);

const NPM_ARCH_SECTION = `## Architecture and Pipelines

Interactive Mermaid pipeline graphs render on GitHub:
**[View Architecture & Mermaid Diagrams on GitHub](https://github.com/AbdellahDeveloper/unbla#architecture-and-pipelines)**

- **End-to-End Detection & Recovery Flow:** \`detectUnblaFormat\` routes to read-only \`--detect\`, single-file inverse passes, or ordered directory recovery (JS -> WASM \`ops_*\` hints -> ASAR/Python/Native/Containers -> optional \`--preserve-self-hashes\` & \`--hash-manifest\`).
- **JavaScript AST & Hybrid VM Pipeline (\`src/passes/js/\`):** Strips \`BLA_BIND_SCOPE_CHECK\` and honey sourcemaps, resolves containment corpus & frame-seed perturbations (\`JS-1\` / \`JS-2\` / \`JS-3\` sandboxed \`node:vm\` + MBA + Stage-2 string recovery), runs SCC tree-shaking, and applies optional \`JS-4 --polish\`.
- **WebAssembly Symbolic Recovery (\`src/passes/wasm/wasm.ts\`):** Prunes custom enclave/honey sections, drops \`enclave_export_*\` / \`canary_export_*\` alias floods, applies cross-module \`ops_<4hex>_*\` rename hints, and runs \`W-1\` boundary or \`W-2\` symbolic stack evaluation (SIMD \`0xfd\`, Atomics \`0xfe\`, Reftypes).`;

function prepareForNpm() {
  if (!fs.existsSync(README_PATH)) return;
  const original = fs.readFileSync(README_PATH, "utf8");
  fs.writeFileSync(BACKUP_PATH, original, "utf8");

  let transformed = original.replace(
    /## Architecture and Pipelines\r?\n[\s\S]*?(?=\r?\n---\r?\n)/,
    NPM_ARCH_SECTION
  );
  transformed = transformed.replace(/```mermaid[\s\S]*?```\r?\n?/g, "");

  if (transformed !== original) {
    fs.writeFileSync(README_PATH, transformed, "utf8");
  }
}

function restoreOriginal() {
  if (!fs.existsSync(BACKUP_PATH)) return;
  const original = fs.readFileSync(BACKUP_PATH, "utf8");
  fs.writeFileSync(README_PATH, original, "utf8");
  fs.rmSync(BACKUP_PATH, { force: true });
}

const mode = process.argv[2];
if (mode === "--prepare") {
  prepareForNpm();
} else if (mode === "--restore") {
  restoreOriginal();
} else {
  console.error("Usage: node scripts/npm-readme.mjs <--prepare|--restore>");
  process.exit(1);
}
