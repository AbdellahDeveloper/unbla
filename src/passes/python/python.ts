import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import type {
  PycRecoveryStats,
  PythonDiagnostics,
  PythonSourceResult,
  PythonStrategyMode,
} from "../../core/types.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PY_TOOL = path.join(__dirname, "py_unbla.py");

export function unblaPythonSource(
  filePath: string,
  strategy: PythonStrategyMode = "Py-2-ast-dataflow"
): PythonSourceResult {
  const mode = strategy === "Py-1-naive" ? "py-naive" : "py-recover";
  const stdout = execFileSync("python", [PY_TOOL, mode, filePath], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout) as PythonSourceResult;
}

export function unblaPythonPyc(inputPath: string, outputPath: string): PycRecoveryStats {
  const stdout = execFileSync("python", [PY_TOOL, "pyc-recover", inputPath, outputPath], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout) as PycRecoveryStats;
}

export function inspectPythonSource(filePath: string): { readonly diagnostics: PythonDiagnostics } {
  const stdout = execFileSync("python", [PY_TOOL, "py-inspect", filePath], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout) as { readonly diagnostics: PythonDiagnostics };
}

export function inspectPythonPyc(filePath: string): PycRecoveryStats {
  const stdout = execFileSync("python", [PY_TOOL, "pyc-inspect", filePath], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout) as PycRecoveryStats;
}
