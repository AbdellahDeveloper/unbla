import * as parser from "@babel/parser";
import _traverse from "@babel/traverse";
import { generate } from "@babel/generator";
import * as t from "@babel/types";
import type { BlaJsHarness, EvalResult } from "../../core/types.js";
import { isStructuralHoneySourceMap } from "../electron/asar-and-fuses.js";

const traverseMod = _traverse as unknown as { default?: typeof _traverse };
export const traverse: typeof _traverse =
  typeof _traverse === "function" ? _traverse : (traverseMod.default ?? _traverse);
export { generate };

type EvalFnEntry = { readonly __astFn: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression };
export type PureEvalEnv = Record<string, unknown>;

interface EvalBudget {
  steps: number;
}

type BlockExecResult =
  | { readonly ok: false }
  | { readonly ok: true; readonly returned: boolean; readonly value?: unknown };

function isAstFnEntry(v: unknown): v is EvalFnEntry {
  return typeof v === "object" && v !== null && "__astFn" in v;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null;
}

function toIntOrNum(v: unknown): number | null {
  return typeof v === "number" ? v : null;
}

export function parseJsAst(code: string, filename = "module.js"): t.File {
  const isTs = /\.tsx?$/i.test(filename);
  const plugins: parser.ParserPlugin[] = isTs ? ["typescript", "jsx"] : ["jsx"];
  return parser.parse(code, {
    sourceType: "unambiguous",
    allowReturnOutsideFunction: true,
    plugins,
  });
}

/**
 * Pure AST evaluator supporting BLA's integer, bitwise, Math.imul, string,
 * Uint32Array, array/object lookup, for-loop corpus digest, and nibble decoder IIFEs.
 */
export function evalAstPure(
  node: t.Node | null | undefined,
  env: PureEvalEnv = Object.create(null) as PureEvalEnv,
  budget: EvalBudget = { steps: 250000 }
): EvalResult<unknown> {
  if (--budget.steps <= 0) return { ok: false };
  if (!node) return { ok: false };

  switch (node.type) {
    case "NumericLiteral":
    case "StringLiteral":
    case "BooleanLiteral":
      return { ok: true, value: node.value };
    case "NullLiteral":
      return { ok: true, value: null };
    case "Identifier": {
      if (node.name === "undefined") return { ok: true, value: undefined };
      if (node.name in env) return { ok: true, value: env[node.name] };
      if (node.name === "Math") return { ok: true, value: Math };
      if (node.name === "Uint32Array") return { ok: true, value: Uint32Array };
      if (node.name === "Array") return { ok: true, value: Array };
      if (node.name === "Object") return { ok: true, value: Object };
      if (node.name === "String") return { ok: true, value: String };
      if (node.name === "Number") return { ok: true, value: Number };
      return { ok: false };
    }
    case "ParenthesizedExpression":
      return evalAstPure(node.expression, env, budget);
    case "ArrayExpression": {
      const arr: unknown[] = [];
      for (const el of node.elements) {
        if (!el) {
          arr.push(undefined);
          continue;
        }
        const r = evalAstPure(el, env, budget);
        if (!r.ok) return { ok: false };
        arr.push(r.value);
      }
      return { ok: true, value: arr };
    }
    case "ObjectExpression": {
      const obj: Record<string, unknown> = {};
      for (const prop of node.properties) {
        if (prop.type !== "ObjectProperty") return { ok: false };
        let key: unknown;
        if (!prop.computed && prop.key.type === "Identifier") key = prop.key.name;
        else if (!prop.computed && prop.key.type === "StringLiteral") key = prop.key.value;
        else {
          const kr = evalAstPure(prop.key, env, budget);
          if (!kr.ok) return { ok: false };
          key = kr.value;
        }
        const vr = evalAstPure(prop.value, env, budget);
        if (!vr.ok) return { ok: false };
        obj[String(key)] = vr.value;
      }
      return { ok: true, value: obj };
    }
    case "NewExpression": {
      if (node.callee.type === "Identifier" && node.callee.name === "Uint32Array") {
        const args: unknown[] = [];
        for (const a of node.arguments) {
          const r = evalAstPure(a, env, budget);
          if (!r.ok) return { ok: false };
          args.push(r.value);
        }
        const first = args[0];
        if (typeof first === "number") return { ok: true, value: new Uint32Array(first) };
        if (Array.isArray(first)) {
          return { ok: true, value: new Uint32Array(first.map((n) => Number(n))) };
        }
        if (first instanceof Uint32Array) return { ok: true, value: new Uint32Array(first) };
        return { ok: true, value: new Uint32Array(0) };
      }
      return { ok: false };
    }
    case "UnaryExpression": {
      if (node.operator === "typeof") {
        if (node.argument.type === "Identifier" && !(node.argument.name in env)) {
          return { ok: false };
        }
        const r = evalAstPure(node.argument, env, budget);
        if (!r.ok) return { ok: false };
        return { ok: true, value: typeof r.value };
      }
      if (node.operator === "void") {
        evalAstPure(node.argument, env, budget);
        return { ok: true, value: undefined };
      }
      const arg = evalAstPure(node.argument, env, budget);
      if (!arg.ok) return { ok: false };
      switch (node.operator) {
        case "-": return { ok: true, value: -Number(arg.value) };
        case "+": return { ok: true, value: +Number(arg.value) };
        case "~": return { ok: true, value: ~Number(arg.value) };
        case "!": return { ok: true, value: !arg.value };
        default: return { ok: false };
      }
    }
    case "BinaryExpression": {
      const l = evalAstPure(node.left, env, budget);
      if (!l.ok) return { ok: false };
      const r = evalAstPure(node.right, env, budget);
      if (!r.ok) return { ok: false };
      const a = l.value;
      const b = r.value;
      switch (node.operator) {
        case "+":
          if (typeof a === "string" || typeof b === "string") {
            return { ok: true, value: `${String(a)}${String(b)}` };
          }
          return { ok: true, value: Number(a) + Number(b) };
        case "-": return { ok: true, value: Number(a) - Number(b) };
        case "*": return { ok: true, value: Number(a) * Number(b) };
        case "/": return { ok: true, value: Number(a) / Number(b) };
        case "%": return { ok: true, value: Number(a) % Number(b) };
        case "&": return { ok: true, value: Number(a) & Number(b) };
        case "|": return { ok: true, value: Number(a) | Number(b) };
        case "^": return { ok: true, value: Number(a) ^ Number(b) };
        case "<<": return { ok: true, value: Number(a) << Number(b) };
        case ">>": return { ok: true, value: Number(a) >> Number(b) };
        case ">>>": return { ok: true, value: Number(a) >>> Number(b) };
        case "===": return { ok: true, value: a === b };
        case "!==": return { ok: true, value: a !== b };
        case "==": return { ok: true, value: a == b };
        case "!=": return { ok: true, value: a != b };
        case "<": return { ok: true, value: (a as number) < (b as number) };
        case "<=": return { ok: true, value: (a as number) <= (b as number) };
        case ">": return { ok: true, value: (a as number) > (b as number) };
        case ">=": return { ok: true, value: (a as number) >= (b as number) };
        default: return { ok: false };
      }
    }
    case "LogicalExpression": {
      const l = evalAstPure(node.left, env, budget);
      if (!l.ok) return { ok: false };
      if (node.operator === "&&") return l.value ? evalAstPure(node.right, env, budget) : l;
      if (node.operator === "||") return l.value ? l : evalAstPure(node.right, env, budget);
      if (node.operator === "??") return l.value !== null && l.value !== undefined ? l : evalAstPure(node.right, env, budget);
      return { ok: false };
    }
    case "ConditionalExpression": {
      const tst = evalAstPure(node.test, env, budget);
      if (!tst.ok) return { ok: false };
      return tst.value ? evalAstPure(node.consequent, env, budget) : evalAstPure(node.alternate, env, budget);
    }
    case "MemberExpression": {
      const obj = evalAstPure(node.object, env, budget);
      if (!obj.ok || obj.value === null || obj.value === undefined) return { ok: false };
      let prop: unknown;
      if (!node.computed && node.property.type === "Identifier") {
        prop = node.property.name;
      } else {
        const pr = evalAstPure(node.property, env, budget);
        if (!pr.ok) return { ok: false };
        prop = pr.value;
      }
      if (typeof prop === "string" && /^(__proto__|constructor|prototype)$/.test(prop)) {
        if (prop === "constructor" && typeof obj.value === "string") return { ok: true, value: String };
        return { ok: false };
      }
      if (obj.value === String && prop === "fromCharCode") {
        return { ok: true, value: String.fromCharCode };
      }
      if (typeof obj.value === "string") {
        if (prop === "length") return { ok: true, value: obj.value.length };
        if (typeof prop === "number") return { ok: true, value: obj.value[prop] };
        return { ok: false };
      }
      if (obj.value instanceof Uint32Array) {
        if (prop === "length") return { ok: true, value: obj.value.length };
        if (typeof prop === "number" || typeof prop === "string") {
          return { ok: true, value: obj.value[Number(prop)] };
        }
        return { ok: false };
      }
      if (Array.isArray(obj.value)) {
        if (prop === "length") return { ok: true, value: obj.value.length };
        return { ok: true, value: obj.value[Number(prop)] };
      }
      if (isPlainRecord(obj.value)) {
        return { ok: true, value: obj.value[String(prop)] };
      }
      return { ok: false };
    }
    case "CallExpression": {
      if (
        node.callee.type === "MemberExpression" &&
        !node.callee.computed &&
        node.callee.object.type === "Identifier" &&
        node.callee.object.name === "Math" &&
        node.callee.property.type === "Identifier" &&
        node.callee.property.name === "imul"
      ) {
        if (node.arguments.length < 2) return { ok: false };
        const a = evalAstPure(node.arguments[0], env, budget);
        const b = evalAstPure(node.arguments[1], env, budget);
        if (!a.ok || !b.ok) return { ok: false };
        return { ok: true, value: Math.imul(Number(a.value), Number(b.value)) };
      }
      if (node.callee.type === "MemberExpression" && !node.callee.computed && node.callee.property.type === "Identifier") {
        const recvRes = evalAstPure(node.callee.object, env, budget);
        if (!recvRes.ok) return { ok: false };
        const args: unknown[] = [];
        for (const a of node.arguments) {
          const ar = evalAstPure(a, env, budget);
          if (!ar.ok) return { ok: false };
          args.push(ar.value);
        }
        const m = node.callee.property.name;
        if (typeof recvRes.value === "string") {
          if (m === "charCodeAt") return { ok: true, value: recvRes.value.charCodeAt(Number(args[0] ?? 0)) };
          if (m === "slice") {
            return {
              ok: true,
              value: recvRes.value.slice(
                args[0] === undefined ? undefined : Number(args[0]),
                args[1] === undefined ? undefined : Number(args[1])
              ),
            };
          }
        }
        if (recvRes.value === String && m === "fromCharCode") {
          return { ok: true, value: String.fromCharCode(...args.map((x) => Number(x))) };
        }
        if (recvRes.value === Array && m === "isArray") {
          return { ok: true, value: Array.isArray(args[0]) };
        }
        if (recvRes.value === Object && m === "freeze") {
          return { ok: true, value: args[0] };
        }
      }
      let fnNode: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression | null = null;
      if (node.callee.type === "FunctionExpression" || node.callee.type === "ArrowFunctionExpression") {
        fnNode = node.callee;
      } else if (node.callee.type === "Identifier") {
        const bound = env[node.callee.name];
        if (isAstFnEntry(bound)) fnNode = bound.__astFn;
      }
      if (fnNode) {
        const argVals: unknown[] = [];
        for (const a of node.arguments) {
          const ar = evalAstPure(a, env, budget);
          if (!ar.ok) return { ok: false };
          argVals.push(ar.value);
        }
        return execPureFn(fnNode, argVals, env, budget);
      }
      if (node.callee.type === "Identifier" && env[node.callee.name] === String.fromCharCode) {
        const argVals: number[] = [];
        for (const a of node.arguments) {
          const ar = evalAstPure(a, env, budget);
          if (!ar.ok) return { ok: false };
          argVals.push(Number(ar.value));
        }
        return { ok: true, value: String.fromCharCode(...argVals) };
      }
      return { ok: false };
    }
    case "TemplateLiteral": {
      const firstQuasi = node.quasis[0];
      let out = firstQuasi ? (firstQuasi.value.cooked ?? firstQuasi.value.raw) : "";
      for (let i = 0; i < node.expressions.length; i += 1) {
        const er = evalAstPure(node.expressions[i], env, budget);
        if (!er.ok) return { ok: false };
        const q = node.quasis[i + 1];
        out += String(er.value) + (q ? (q.value.cooked ?? q.value.raw) : "");
      }
      return { ok: true, value: out };
    }
    default:
      return { ok: false };
  }
}

function execPureBlock(stmts: readonly t.Statement[], localEnv: PureEvalEnv, budget: EvalBudget): BlockExecResult {
  for (const st of stmts) {
    if (--budget.steps <= 0) return { ok: false };
    if (st.type === "VariableDeclaration") {
      for (const d of st.declarations) {
        if (d.id.type !== "Identifier") return { ok: false };
        if (d.init) {
          const r = evalAstPure(d.init, localEnv, budget);
          if (!r.ok) return { ok: false };
          localEnv[d.id.name] = r.value;
        } else {
          localEnv[d.id.name] = undefined;
        }
      }
    } else if (st.type === "ReturnStatement") {
      if (!st.argument) return { ok: true, returned: true, value: undefined };
      const r = evalAstPure(st.argument, localEnv, budget);
      if (!r.ok) return { ok: false };
      return { ok: true, returned: true, value: r.value };
    } else if (st.type === "IfStatement") {
      const tRes = evalAstPure(st.test, localEnv, budget);
      if (!tRes.ok) return { ok: false };
      const branch = tRes.value ? st.consequent : st.alternate;
      if (branch) {
        const list = branch.type === "BlockStatement" ? branch.body : [branch];
        const bRes = execPureBlock(list, localEnv, budget);
        if (!bRes.ok) return bRes;
        if (bRes.returned) return bRes;
      }
    } else if (st.type === "ExpressionStatement") {
      const r = execPureExprStmt(st.expression, localEnv, budget);
      if (!r.ok) return { ok: false };
    } else if (st.type === "ForStatement") {
      if (st.init) {
        if (st.init.type === "VariableDeclaration") {
          const initRes = execPureBlock([st.init], localEnv, budget);
          if (!initRes.ok) return initRes;
        } else {
          const initR = execPureExprStmt(st.init, localEnv, budget);
          if (!initR.ok) return { ok: false };
        }
      }
      let guard = 0;
      while (guard++ < 5000) {
        if (st.test) {
          const tst = evalAstPure(st.test, localEnv, budget);
          if (!tst.ok) return { ok: false };
          if (!tst.value) break;
        }
        const bodyStmts = st.body.type === "BlockStatement" ? st.body.body : [st.body];
        const bRes = execPureBlock(bodyStmts, localEnv, budget);
        if (!bRes.ok) return bRes;
        if (bRes.returned) return bRes;
        if (st.update) {
          const uRes = execPureExprStmt(st.update, localEnv, budget);
          if (!uRes.ok) return { ok: false };
        }
      }
      if (guard >= 5000) return { ok: false };
    } else {
      return { ok: false };
    }
  }
  return { ok: true, returned: false };
}

function execPureExprStmt(expr: t.Expression, localEnv: PureEvalEnv, budget: EvalBudget): EvalResult<unknown> {
  if (expr.type === "AssignmentExpression") {
    const valR = evalAstPure(expr.right, localEnv, budget);
    if (!valR.ok) return { ok: false };
    const applyOp = (cur: unknown, rhs: unknown): unknown => {
      switch (expr.operator) {
        case "=": return rhs;
        case "+=": {
          if (typeof cur === "string" || typeof rhs === "string") return `${String(cur)}${String(rhs)}`;
          return Number(cur) + Number(rhs);
        }
        case "-=": return Number(cur) - Number(rhs);
        case "^=": return Number(cur) ^ Number(rhs);
        default: return undefined;
      }
    };
    if (expr.left.type === "Identifier") {
      const next = applyOp(localEnv[expr.left.name], valR.value);
      if (next === undefined) return { ok: false };
      localEnv[expr.left.name] = next;
      return { ok: true, value: next };
    }
    if (expr.left.type === "MemberExpression") {
      const objR = evalAstPure(expr.left.object, localEnv, budget);
      const keyR = expr.left.computed
        ? evalAstPure(expr.left.property, localEnv, budget)
        : expr.left.property.type === "Identifier"
          ? ({ ok: true, value: expr.left.property.name } as const)
          : ({ ok: false } as const);
      if (!objR.ok || !keyR.ok) return { ok: false };
      if (objR.value instanceof Uint32Array) {
        const idx = Number(keyR.value);
        const next = applyOp(objR.value[idx], valR.value);
        if (next === undefined) return { ok: false };
        objR.value[idx] = Number(next);
        return { ok: true, value: next };
      }
      if (isPlainRecord(objR.value)) {
        const key = String(keyR.value);
        const next = applyOp(objR.value[key], valR.value);
        if (next === undefined) return { ok: false };
        objR.value[key] = next;
        return { ok: true, value: next };
      }
    }
    return { ok: false };
  }
  if (expr.type === "UpdateExpression" && expr.argument.type === "Identifier") {
    const cur = toIntOrNum(localEnv[expr.argument.name]) ?? 0;
    const next = cur + (expr.operator === "++" ? 1 : -1);
    localEnv[expr.argument.name] = next;
    return { ok: true, value: next };
  }
  return evalAstPure(expr, localEnv, budget);
}

function execPureFn(
  fnNode: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression,
  argVals: readonly unknown[],
  outerEnv: PureEvalEnv,
  budget: EvalBudget
): EvalResult<unknown> {
  const localEnv: PureEvalEnv = Object.create(outerEnv) as PureEvalEnv;
  for (let i = 0; i < fnNode.params.length; i += 1) {
    const p = fnNode.params[i];
    if (!p) return { ok: false };
    if (p.type === "Identifier") {
      localEnv[p.name] = i < argVals.length ? argVals[i] : undefined;
    } else if (p.type === "AssignmentPattern" && p.left.type === "Identifier") {
      if (i < argVals.length && argVals[i] !== undefined) {
        localEnv[p.left.name] = argVals[i];
      } else {
        const def = evalAstPure(p.right, localEnv, budget);
        if (!def.ok) return { ok: false };
        localEnv[p.left.name] = def.value;
      }
    } else {
      return { ok: false };
    }
  }
  if (fnNode.body.type !== "BlockStatement") {
    return evalAstPure(fnNode.body, localEnv, budget);
  }
  const bRes = execPureBlock(fnNode.body.body, localEnv, budget);
  if (!bRes.ok) return { ok: false };
  return { ok: true, value: bRes.returned ? bRes.value : undefined };
}

/**
 * Strip honey base64 inline sourceMappingURL comments & @ts-nocheck.
 */
export function stripHoneyJsComments(ast: t.File): boolean {
  let strippedSourceMap = false;
  const cleanCommentList = (comments: t.Comment[] | null | undefined): t.Comment[] | undefined => {
    if (!Array.isArray(comments)) return comments ?? undefined;
    return comments.filter((c) => {
      const val = c.value.trim();
      if (val === "@ts-nocheck") return false;
      if (val.startsWith("# sourceMappingURL=data:application/json")) {
        const b64Idx = val.indexOf("base64,");
        if (b64Idx !== -1) {
          try {
            const jsonText = Buffer.from(val.slice(b64Idx + 7), "base64").toString("utf8");
            if (isStructuralHoneySourceMap(jsonText)) {
              strippedSourceMap = true;
              return false;
            }
          } catch {
            // keep if invalid base64
          }
        }
      }
      return true;
    });
  };

  traverse(ast, {
    enter(path) {
      if (path.node.leadingComments) path.node.leadingComments = cleanCommentList(path.node.leadingComments) ?? null;
      if (path.node.trailingComments) path.node.trailingComments = cleanCommentList(path.node.trailingComments) ?? null;
      if (path.node.innerComments) path.node.innerComments = cleanCommentList(path.node.innerComments) ?? null;
    },
  });
  if (ast.comments) ast.comments = cleanCommentList(ast.comments) ?? null;
  return strippedSourceMap;
}

/**
 * Detect structural BLA harness symbols in a JS program.
 */
export function analyzeBlaJsHarness(ast: t.File): BlaJsHarness {
  const harnessNames = new Set<string>();
  const selfSealFnNames = new Set<string>();
  const stepperFnNames = new Set<string>();
  let corpusName: string | null = null;
  let corpusFnName: string | null = null;
  let corpusDigestVarName: string | null = null;
  let stateRingVarName: string | null = null;
  let shadowHeapVarName: string | null = null;
  let latchPropName: string | null = null;
  let latchInitPair: readonly [number, number] | null = null;
  let runtimeSeedVarName: string | null = null;
  let runtimeSeedHasEntropy = false;
  let runtimeEpochAliasName: string | null = null;
  let integrityDigestVarName: string | null = null;
  let matrixVarName: string | null = null;

  for (const stmt of ast.program.body) {
    if (stmt.type === "ImportDeclaration") {
      if (stmt.source.value.startsWith("data:text/javascript,")) {
        for (const s of stmt.specifiers) harnessNames.add(s.local.name);
      }
    }
    if (stmt.type === "VariableDeclaration") {
      for (const decl of stmt.declarations) {
        if (decl.id.type !== "Identifier" || !decl.init) continue;
        const name = decl.id.name;
        const code = generate(decl.init).code;
        if (name.startsWith("_interlockSafetyCorpus_")) {
          corpusName = name;
          harnessNames.add(name);
        } else if (decl.init.type === "MemberExpression" && code === "import.meta.url") {
          harnessNames.add(name);
        } else if (
          decl.init.type === "ObjectExpression" &&
          decl.init.properties.some(
            (p) =>
              p.type === "ObjectProperty" &&
              p.value.type === "NewExpression" &&
              p.value.callee.type === "Identifier" &&
              p.value.callee.name === "Uint32Array"
          )
        ) {
          stateRingVarName = name;
          harnessNames.add(name);
          for (const p of decl.init.properties) {
            if (
              p.type === "ObjectProperty" &&
              p.key.type === "Identifier" &&
              p.value.type === "NewExpression" &&
              p.value.arguments[0]?.type === "ArrayExpression" &&
              p.value.arguments[0].elements.length >= 2
            ) {
              latchPropName = p.key.name;
              const e0 = p.value.arguments[0].elements[0];
              const e1 = p.value.arguments[0].elements[1];
              if (e0?.type === "NumericLiteral" && e1?.type === "NumericLiteral") {
                latchInitPair = [e0.value, e1.value];
              }
            }
          }
        } else if (
          name.startsWith("shadowHeap") ||
          (decl.init.type === "ObjectExpression" &&
            decl.init.properties.some((p) => p.type === "ObjectProperty" && p.key.type === "Identifier" && p.key.name === "rollingMask") &&
            decl.init.properties.some((p) => p.type === "ObjectProperty" && p.key.type === "Identifier" && p.key.name === "slots"))
        ) {
          shadowHeapVarName = name;
          harnessNames.add(name);
        } else if (name.startsWith("_runtimeStateMatrix_")) {
          matrixVarName = name;
          harnessNames.add(name);
        } else if (
          corpusFnName &&
          decl.init.type === "CallExpression" &&
          decl.init.callee.type === "Identifier" &&
          decl.init.callee.name === corpusFnName
        ) {
          corpusDigestVarName = name;
          harnessNames.add(name);
        } else if (
          name.startsWith("runtimeSeed") ||
          (code.includes(".length >= 0") &&
            (stateRingVarName ? code.includes(stateRingVarName) : /corpusDigest|integrityDigest/.test(code))) ||
          (corpusFnName && code.includes(corpusFnName) && code.includes("==="))
        ) {
          runtimeSeedVarName = name;
          runtimeSeedHasEntropy =
            /hrtime|Date\.now|process\.pid/.test(code) ||
            (/\bintegrityDigest/.test(code) && !/!==\s*0\s*\?\s*0\s*:/.test(code));
          harnessNames.add(name);
        } else if (runtimeSeedVarName && decl.init.type === "Identifier" && decl.init.name === runtimeSeedVarName) {
          runtimeEpochAliasName = name;
          harnessNames.add(name);
        } else if (/^(integrityDigest|_integrity)/.test(name) || (/measureIntegrity/.test(code) && !code.includes(".length >= 0"))) {
          integrityDigestVarName = name;
          harnessNames.add(name);
        } else if (
          /^_bla(?:Asar|Sidecar|Init)|sidecar\.v1\.json|__blaAsarSidecarDigest/.test(code) ||
          (/createHash\(["']sha256["']\)/.test(code) && /missing:/.test(code) && /__expected/.test(code) && /0xffffffff/i.test(code))
        ) {
          harnessNames.add(name);
        } else if (/^(?:_enclaveManifests|_runtimeStateManifest|systemDiagnosticLog_|canaryCredentialHoneypot_)/.test(name)) {
          harnessNames.add(name);
        }
      }
    }
    if (stmt.type === "FunctionDeclaration" && stmt.id) {
      const fnName = stmt.id.name;
      if (fnName.startsWith("_deriveContainmentCorpusDigest_")) {
        corpusFnName = fnName;
        harnessNames.add(fnName);
      } else if (fnName.startsWith("measureIntegrity")) {
        selfSealFnNames.add(fnName);
        harnessNames.add(fnName);
      } else if (fnName.startsWith("stepShadowHeap")) {
        stepperFnNames.add(fnName);
        harnessNames.add(fnName);
      } else if (/^(?:probeCanaryHoneypot_|collectEnvironmentDiagnostics_|crashSignalHandler_|diffFrontier_)/.test(fnName)) {
        harnessNames.add(fnName);
      } else {
        const bodyTxt = generate(stmt).code;
        if (/NODE_OPTIONS|node:inspector|openSync|~self-digest-|integrity check failed/.test(bodyTxt)) {
          selfSealFnNames.add(fnName);
          harnessNames.add(fnName);
        } else if (
          /^function\s+advanceSlotCursor/.test(bodyTxt) ||
          (((stateRingVarName && bodyTxt.includes(stateRingVarName)) || (shadowHeapVarName && bodyTxt.includes(shadowHeapVarName))) &&
            bodyTxt.includes("rollingMask"))
        ) {
          stepperFnNames.add(fnName);
          harnessNames.add(fnName);
        }
      }
    }
  }

  return {
    harnessNames,
    selfSealFnNames,
    stepperFnNames,
    corpusName,
    corpusFnName,
    corpusDigestVarName,
    stateRingVarName,
    shadowHeapVarName,
    latchPropName,
    latchInitPair,
    runtimeSeedVarName,
    runtimeSeedHasEntropy,
    runtimeEpochAliasName,
    integrityDigestVarName,
    matrixVarName,
  };
}

/**
 * Unwrap single-use function name restorations via `Object.defineProperty(fn, "name", { value: "orig" })`
 * AND single-owner CJS exports (`module.exports = { exportedKey: scrambledLocalFn }`).
 */
export function recoverJsFunctionNames(ast: t.File): number {
  let recoveredCount = 0;
  const renames: Array<{
    from: string;
    to: string;
    pathToRemove: { remove(): void } | null;
  }> = [];

  traverse(ast, {
    ExpressionStatement(p) {
      const expr = p.node.expression;
      if (
        expr.type === "CallExpression" &&
        expr.callee.type === "MemberExpression" &&
        expr.callee.object.type === "Identifier" &&
        expr.callee.object.name === "Object" &&
        expr.callee.property.type === "Identifier" &&
        expr.callee.property.name === "defineProperty" &&
        expr.arguments.length >= 3 &&
        expr.arguments[0]?.type === "Identifier" &&
        expr.arguments[1]?.type === "StringLiteral" &&
        expr.arguments[1].value === "name" &&
        expr.arguments[2]?.type === "ObjectExpression"
      ) {
        const valProp = expr.arguments[2].properties.find(
          (pr): pr is t.ObjectProperty =>
            pr.type === "ObjectProperty" && pr.key.type === "Identifier" && pr.key.name === "value"
        );
        if (valProp && valProp.value.type === "StringLiteral") {
          renames.push({ from: expr.arguments[0].name, to: valProp.value.value, pathToRemove: p });
        }
      }
    },
    AssignmentExpression(p) {
      if (
        p.parentPath.isExpressionStatement() &&
        p.parentPath.parent.type === "Program" &&
        p.node.left.type === "MemberExpression" &&
        generate(p.node.left).code === "module.exports" &&
        p.node.right.type === "ObjectExpression"
      ) {
        for (const prop of p.node.right.properties) {
          if (
            prop.type === "ObjectProperty" &&
            !prop.computed &&
            prop.key.type === "Identifier" &&
            prop.value.type === "Identifier" &&
            prop.key.name !== prop.value.name
          ) {
            renames.push({ from: prop.value.name, to: prop.key.name, pathToRemove: null });
          }
        }
      }
    },
  });

  const seenTargets = new Set<string>();
  for (const r of renames) {
    if (seenTargets.has(r.from) || seenTargets.has(r.to)) {
      if (r.pathToRemove) r.pathToRemove.remove();
      continue;
    }
    traverse(ast, {
      Program(p) {
        const binding = p.scope.getBinding(r.from);
        if (binding && !p.scope.hasBinding(r.to)) {
          p.scope.rename(r.from, r.to);
          seenTargets.add(r.from);
          seenTargets.add(r.to);
          recoveredCount += 1;
        }
        p.stop();
      },
    });
    if (r.pathToRemove) r.pathToRemove.remove();
  }
  return recoveredCount;
}

/**
 * Top-level SCC / dependency garbage collector.
 */
export function treeShakeTopLevelBla(
  ast: t.File,
  harness: BlaJsHarness
): { readonly removedStatements: number; readonly recoveredNames: number } {
  let removedStatements = 0;
  const keptTop: t.Statement[] = [];

  for (const stmt of ast.program.body) {
    if (stmt.type === "ImportDeclaration") {
      if (stmt.source.value.startsWith("data:text/javascript,")) {
        removedStatements += 1;
        continue;
      }
      keptTop.push(stmt);
      continue;
    }
    if (stmt.type === "ExpressionStatement") {
      const expr = stmt.expression;
      const code = generate(expr).code;
      if (expr.type === "UnaryExpression" && expr.operator === "void") {
        removedStatements += 1;
        continue;
      }
      if (
        /^_initRuntimeContext|_runtimeContext|defineProperty\((?:_g|globalThis)|node:inspector|__blaAsarSidecarDigest|__blaSidecarDigest|sidecar\.v1\.json|bla-sidecar|integrity binding mismatch/.test(
          code
        )
      ) {
        removedStatements += 1;
        continue;
      }
      if (
        expr.type === "CallExpression" &&
        expr.callee.type === "FunctionExpression" &&
        (/integrity binding mismatch|__blaSidecarDigest|__blaAsarSidecarDigest|sidecar\.v1\.json/.test(code) ||
          (/createHash\(["']sha256["']\)/.test(code) && /missing:/.test(code) && /__expected/.test(code) && /0xffffffff/i.test(code)))
      ) {
        removedStatements += 1;
        continue;
      }
      if (
        expr.type === "CallExpression" &&
        expr.callee.type === "Identifier" &&
        (harness.selfSealFnNames.has(expr.callee.name) || harness.stepperFnNames.has(expr.callee.name))
      ) {
        removedStatements += 1;
        continue;
      }
    }
    if (stmt.type === "IfStatement" || stmt.type === "TryStatement") {
      const code = generate(stmt).code;
      if (
        /sidecar\.v1\.json|__blaAsarSidecarDigest|__blaSidecarDigest|NODE_OPTIONS|measureIntegrity|integrity binding mismatch/.test(code) ||
        (/createHash\(["']sha256["']\)/.test(code) && /missing:/.test(code) && /__expected/.test(code) && /0xffffffff/i.test(code))
      ) {
        removedStatements += 1;
        continue;
      }
    }
    keptTop.push(stmt);
  }
  ast.program.body = keptTop;

  const declMap = new Map<string, Set<number>>();
  const roots = new Set<number>();
  const nonRootHarnessNames = new Set(harness.harnessNames);

  ast.program.body.forEach((stmt, idx) => {
    if (stmt.type === "ExportNamedDeclaration" || stmt.type === "ExportDefaultDeclaration" || stmt.type === "ExportAllDeclaration") {
      roots.add(idx);
      return;
    }
    if (stmt.type === "ImportDeclaration") {
      for (const sp of stmt.specifiers) {
        let set = declMap.get(sp.local.name);
        if (!set) {
          set = new Set<number>();
          declMap.set(sp.local.name, set);
        }
        set.add(idx);
      }
      if (stmt.source.value !== "node:module") {
        roots.add(idx);
      }
      return;
    }
    if ((stmt.type === "FunctionDeclaration" || stmt.type === "ClassDeclaration") && stmt.id) {
      let set = declMap.get(stmt.id.name);
      if (!set) {
        set = new Set<number>();
        declMap.set(stmt.id.name, set);
      }
      set.add(idx);
      return;
    }
    if (stmt.type === "VariableDeclaration") {
      let hasPatternOrSideEffect = false;
      let allHarnessDecls = stmt.declarations.length > 0;
      for (const d of stmt.declarations) {
        if (d.id.type === "Identifier") {
          const n = d.id.name;
          let set = declMap.get(n);
          if (!set) {
            set = new Set<number>();
            declMap.set(n, set);
          }
          set.add(idx);
          const isKnownHarness =
            nonRootHarnessNames.has(n) ||
            /^(?:_interlockSafetyCorpus_|_enclaveManifests|_runtimeStateManifest|systemDiagnosticLog_|canaryCredentialHoneypot_)/.test(
              n
            );
          if (!isKnownHarness) allHarnessDecls = false;
        } else {
          hasPatternOrSideEffect = true;
          allHarnessDecls = false;
        }
      }
      const code = generate(stmt).code;
      if (!allHarnessDecls && (hasPatternOrSideEffect || /\brequire\(/.test(code))) {
        roots.add(idx);
      }
      return;
    }
    roots.add(idx);
  });

  const refsPerStmt = ast.program.body.map((stmt) => {
    const refs = new Set<string>();
    const wrapped = t.file(t.program([t.cloneNode(stmt, true)]));
    traverse(wrapped, {
      ReferencedIdentifier(p) {
        refs.add(p.node.name);
      },
      AssignmentExpression(p) {
        if (p.node.left.type === "Identifier") refs.add(p.node.left.name);
      },
    });
    return refs;
  });

  const live = new Set<number>(roots);
  const queue = [...roots];
  while (queue.length > 0) {
    const cur = queue.pop();
    if (cur === undefined) break;
    const refs = refsPerStmt[cur];
    if (!refs) continue;
    for (const refName of refs) {
      const providers = declMap.get(refName);
      if (!providers) continue;
      for (const pIdx of providers) {
        if (!live.has(pIdx)) {
          live.add(pIdx);
          queue.push(pIdx);
        }
      }
    }
  }

  const finalBody: t.Statement[] = [];
  ast.program.body.forEach((stmt, idx) => {
    if (live.has(idx)) {
      finalBody.push(stmt);
    } else {
      removedStatements += 1;
    }
  });
  ast.program.body = finalBody;

  const recoveredNames = recoverJsFunctionNames(ast);
  return { removedStatements, recoveredNames };
}
