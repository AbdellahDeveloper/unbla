import type * as t from "@babel/types";
import type { AstEvaluator, EvalResult, JsRecoverOptions, JsRecoveryResult } from "../../core/types.js";
import { evalAstPure, parseJsAst, type PureEvalEnv } from "./js-ast-shared.js";
import { runJsUnblaPipeline } from "./js-pipeline.js";

/**
 * Strategy JS-2: Pure Static AST Dataflow + Algebraic Evaluator (ZERO `node:vm` or `eval`).
 */
export const StaticAstEvaluator: AstEvaluator = {
  name: "JS-2-pure-static",

  evalAst(node: t.Node | null | undefined, env: Record<string, unknown> = {}): EvalResult<unknown> {
    const nullEnv = Object.assign(Object.create(null) as PureEvalEnv, env);
    return evalAstPure(node, nullEnv);
  },

  evalSnippet(codeSnippet: string, env: Record<string, unknown> = {}): EvalResult<unknown> {
    try {
      const ast = parseJsAst(codeSnippet);
      const localEnv = Object.assign(Object.create(null) as PureEvalEnv, env);
      let lastVal: unknown;
      for (const stmt of ast.program.body) {
        if (stmt.type === "FunctionDeclaration" && stmt.id) {
          localEnv[stmt.id.name] = { __astFn: stmt };
        } else if (stmt.type === "VariableDeclaration") {
          for (const d of stmt.declarations) {
            if (d.id.type === "Identifier" && d.init) {
              const r = evalAstPure(d.init, localEnv);
              if (!r.ok) return { ok: false };
              localEnv[d.id.name] = r.value;
            }
          }
        } else if (stmt.type === "ExpressionStatement") {
          const r = evalAstPure(stmt.expression, localEnv);
          if (!r.ok) return { ok: false };
          lastVal = r.value;
        }
      }
      return { ok: true, value: lastVal };
    } catch {
      return { ok: false };
    }
  },
};

export function staticRecoverJs(source: string, options: JsRecoverOptions = {}): JsRecoveryResult {
  return runJsUnblaPipeline(source, options, StaticAstEvaluator);
}
