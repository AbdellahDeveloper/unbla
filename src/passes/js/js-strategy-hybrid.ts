import vm from "node:vm";
import * as t from "@babel/types";
import type { AstEvaluator, EvalResult, JsRecoverOptions, JsRecoveryResult } from "../../core/types.js";
import { evalAstPure, generate, traverse, type PureEvalEnv } from "./js-ast-shared.js";
import { runJsUnblaPipeline } from "./js-pipeline.js";

const SAFE_SANDBOX_BASE: Readonly<Record<string, unknown>> = {
  Math,
  Uint32Array,
  Uint8Array,
  Array,
  Object,
  String,
  Number,
  Boolean,
  Buffer,
  TextDecoder,
  parseInt,
  isNaN,
  undefined,
};

const MAX_VM_MS = 50;

function hasUnboundFreeIdentifiers(node: t.Node, env: Record<string, unknown>): boolean {
  if (!t.isExpression(node)) return true;
  let unbound = false;
  const wrapped = t.file(t.program([t.expressionStatement(t.cloneNode(node, true))]));
  traverse(wrapped, {
    ReferencedIdentifier(p) {
      if (unbound) return;
      const name = p.node.name;
      if (Object.hasOwn(SAFE_SANDBOX_BASE, name) || Object.hasOwn(env, name)) return;
      if (p.scope.hasBinding(name)) return;
      unbound = true;
      p.stop();
    },
    UnaryExpression(p) {
      if (unbound) return;
      if (p.node.operator === "typeof" && p.node.argument.type === "Identifier") {
        const name = p.node.argument.name;
        if (!Object.hasOwn(SAFE_SANDBOX_BASE, name) && !Object.hasOwn(env, name) && !p.scope.hasBinding(name)) {
          unbound = true;
          p.stop();
        }
      }
    },
  });
  return unbound;
}

/**
 * Strategy JS-3: Hybrid Structural/Symbolic AST + Sandboxed `node:vm` Partial Evaluator.
 */
export const HybridVmEvaluator: AstEvaluator = {
  name: "JS-3-hybrid-vm",

  evalAst(node: t.Node | null | undefined, env: Record<string, unknown> = {}): EvalResult<unknown> {
    const nullEnv = Object.assign(Object.create(null) as PureEvalEnv, env);
    const pureRes = evalAstPure(node, nullEnv, { steps: 10000 });
    if (pureRes.ok) return pureRes;
    if (!node) return { ok: false };

    try {
      if (hasUnboundFreeIdentifiers(node, env)) return { ok: false };
      const exprCode = generate(node).code;
      if (/\b(require|process|globalThis|import|eval|Function|fetch|fs)\b/.test(exprCode)) {
        return { ok: false };
      }
      const ctx = vm.createContext({ ...SAFE_SANDBOX_BASE, ...env });
      const val: unknown = vm.runInContext(`(${exprCode})`, ctx, { timeout: MAX_VM_MS });
      return { ok: true, value: val };
    } catch {
      return { ok: false };
    }
  },

  evalSnippet(codeSnippet: string, env: Record<string, unknown> = {}): EvalResult<unknown> {
    try {
      if (/\b(require|process|globalThis|fetch|fs)\b/.test(codeSnippet)) {
        return { ok: false };
      }
      const ctx = vm.createContext({ ...SAFE_SANDBOX_BASE, ...env });
      const val: unknown = vm.runInContext(codeSnippet, ctx, { timeout: MAX_VM_MS });
      return { ok: true, value: val };
    } catch {
      return { ok: false };
    }
  },
};

export function hybridRecoverJs(source: string, options: JsRecoverOptions = {}): JsRecoveryResult {
  return runJsUnblaPipeline(source, options, HybridVmEvaluator);
}
