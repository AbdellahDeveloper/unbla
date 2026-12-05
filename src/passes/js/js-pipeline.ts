import * as t from "@babel/types";
import type { NodePath } from "@babel/traverse";
import type {
  AstEvaluator,
  BlaJsHarness,
  EvalResult,
  JsPolishStats,
  JsRecoverOptions,
  JsRecoveryResult,
  PrimitiveValue,
} from "../../core/types.js";
import {
  traverse,
  generate,
  parseJsAst,
  stripHoneyJsComments,
  analyzeBlaJsHarness,
  treeShakeTopLevelBla,
} from "./js-ast-shared.js";
import {
  stripBindScopeFromJs,
  canonicalizePanelDeriveSymbols,
  polishRecoveredJs,
} from "./js-post-polish.js";

const WITNESS_PAIRS: ReadonlyArray<readonly [number, number]> = [
  [3, 5],
  [-7, 12],
  [0, 255],
  [0x1234567, -99991],
  [-1, 0x7fffffff],
];
const FRAME_SEED_PERTURBATIONS: readonly number[] = [0, 1, 7, 13, 255];

interface ResolvedHarness {
  readonly corpusDigestVal: number | null;
  readonly runtimeSeedVal: number | null;
  readonly matrixVal: number | null;
  readonly latchPair: readonly [number, number];
  readonly latchByte: number;
  readonly moduleSeedByte: number | null;
}

interface FrameSeedInfo {
  readonly hasShift: boolean;
  readonly initNode: t.Expression;
}

function stubRuntimeEntropyNodes(
  rootNode: t.Expression,
  harness: BlaJsHarness,
  corpusDigestVal: number | null
): t.Expression {
  const wrapFile = t.file(t.program([t.expressionStatement(t.cloneNode(rootNode, true))]));
  traverse(wrapFile, {
    ConditionalExpression(p) {
      const testCode = generate(p.node.test).code;
      if (/\b(?:process|Date)\b/.test(testCode) && /hrtime|Date\.now|process\.pid/.test(generate(p.node).code)) {
        p.replaceWith(t.numericLiteral(0));
        p.skip();
      }
    },
    BinaryExpression(p) {
      if (
        p.node.operator === ">=" &&
        p.node.right.type === "NumericLiteral" &&
        p.node.right.value === 0 &&
        p.node.left.type === "MemberExpression" &&
        !p.node.left.computed &&
        p.node.left.property.type === "Identifier" &&
        p.node.left.property.name === "length"
      ) {
        p.replaceWith(t.booleanLiteral(true));
      } else if (
        p.node.operator === "===" &&
        p.node.left.type === "UnaryExpression" &&
        p.node.left.operator === "typeof" &&
        p.node.left.argument.type === "Identifier" &&
        harness.corpusFnName &&
        p.node.left.argument.name === harness.corpusFnName &&
        p.node.right.type === "StringLiteral"
      ) {
        p.replaceWith(t.booleanLiteral(p.node.right.value === "function"));
      }
    },
    CallExpression(p) {
      if (
        harness.corpusFnName &&
        corpusDigestVal !== null &&
        p.node.callee.type === "Identifier" &&
        p.node.callee.name === harness.corpusFnName
      ) {
        p.replaceWith(t.numericLiteral(corpusDigestVal));
      }
    },
    Identifier(p) {
      if (harness.integrityDigestVarName && p.node.name === harness.integrityDigestVarName) {
        p.replaceWith(t.numericLiteral(0x12345600));
      } else if (harness.corpusDigestVarName && p.node.name === harness.corpusDigestVarName && corpusDigestVal !== null) {
        p.replaceWith(t.numericLiteral(corpusDigestVal));
      }
    },
  });
  const first = wrapFile.program.body[0];
  return first?.type === "ExpressionStatement" ? first.expression : rootNode;
}

function resolveHarnessConstants(
  ast: t.File,
  harness: BlaJsHarness,
  evaluator: AstEvaluator
): ResolvedHarness {
  let corpusDigestVal: number | null = null;
  let runtimeSeedVal: number | null = null;
  let matrixVal: number | null = null;
  const latchPair: readonly [number, number] = harness.latchInitPair ?? [0, 0];

  if (harness.corpusName && harness.corpusFnName) {
    const corpusNode = ast.program.body.find(
      (s): s is t.VariableDeclaration =>
        s.type === "VariableDeclaration" &&
        s.declarations.some((d) => d.id.type === "Identifier" && d.id.name === harness.corpusName)
    );
    const corpusFnNode = ast.program.body.find(
      (s): s is t.FunctionDeclaration =>
        s.type === "FunctionDeclaration" && s.id?.name === harness.corpusFnName
    );
    if (corpusNode && corpusFnNode) {
      const codeSnippet = `${generate(corpusNode).code}\n${generate(corpusFnNode).code}\n${harness.corpusFnName}(0);`;
      const res = evaluator.evalSnippet(codeSnippet, {});
      if (res.ok && typeof res.value === "number") {
        corpusDigestVal = res.value >>> 0;
      }
    }
  }

  if (harness.runtimeSeedVarName) {
    const decl = ast.program.body
      .filter((s): s is t.VariableDeclaration => s.type === "VariableDeclaration")
      .flatMap((s) => s.declarations)
      .find((d) => d.id.type === "Identifier" && d.id.name === harness.runtimeSeedVarName);

    if (decl?.init) {
      const expr = stubRuntimeEntropyNodes(decl.init, harness, corpusDigestVal);
      const env: Record<string, unknown> = {};
      if (harness.stateRingVarName && harness.latchPropName) {
        env[harness.stateRingVarName] = {
          [harness.latchPropName]: new Uint32Array(latchPair),
        };
      }
      const res = evaluator.evalAst(expr, env);
      if (res.ok && typeof res.value === "number") {
        runtimeSeedVal = res.value >>> 0;
      }
    }
  }

  if (harness.matrixVarName) {
    const decl = ast.program.body
      .filter((s): s is t.VariableDeclaration => s.type === "VariableDeclaration")
      .flatMap((s) => s.declarations)
      .find((d) => d.id.type === "Identifier" && d.id.name === harness.matrixVarName);
    if (decl?.init) {
      const expr = stubRuntimeEntropyNodes(decl.init, harness, corpusDigestVal);
      const res = evaluator.evalAst(expr, {});
      if (res.ok && typeof res.value === "number") {
        matrixVal = res.value >>> 0;
      } else {
        matrixVal = 43;
      }
    }
  }

  const latchByte = (latchPair[0] ^ latchPair[1]) & 255;
  const moduleSeedByte =
    runtimeSeedVal !== null
      ? (runtimeSeedVal ^ (runtimeSeedVal >>> 8) ^ (runtimeSeedVal >>> 16) ^ (runtimeSeedVal >>> 24)) & 255
      : null;

  return { corpusDigestVal, runtimeSeedVal, matrixVal, latchPair, latchByte, moduleSeedByte };
}

function recoverStage2EncryptedStrings(ast: t.File, evaluator: AstEvaluator): number {
  let replaced = 0;
  let decoderFnNode: t.FunctionDeclaration | null = null;
  const stage2Decls = new Set<string>();

  for (const stmt of ast.program.body) {
    if (stmt.type === "FunctionDeclaration" && stmt.id && stmt.params.length === 1) {
      const code = generate(stmt).code;
      if (/fromCharCode|from\(|TextDecoder/.test(code) && /\^/.test(code) && /\.length/.test(code)) {
        decoderFnNode = stmt;
        stage2Decls.add(stmt.id.name);
        break;
      }
    }
  }

  if (!decoderFnNode || !decoderFnNode.id) return 0;
  const decoderFnName = decoderFnNode.id.name;
  const fnCode = generate(decoderFnNode).code;

  const varDeclsCode: string[] = [];
  const fnAliases = new Set([decoderFnName, "_blaS"]);
  for (const stmt of ast.program.body) {
    if (stmt.type === "VariableDeclaration") {
      const code = generate(stmt).code;
      const names = stmt.declarations
        .filter((d) => d.id.type === "Identifier")
        .map((d) => (d.id as t.Identifier).name);
      const isFnAliasDecl = stmt.declarations.some(
        (d) =>
          d.id.type === "Identifier" &&
          d.init?.type === "Identifier" &&
          (d.init.name === decoderFnName || d.id.name === "_blaS")
      );
      if (isFnAliasDecl) {
        for (const d of stmt.declarations) {
          if (d.id.type === "Identifier" && d.init?.type === "Identifier" && d.init.name === decoderFnName) {
            fnAliases.add(d.id.name);
          }
        }
      }
      const isTableAlias = /^var\s+_bla[ST]\s*=/.test(code) || isFnAliasDecl;
      const referencedInFn = names.some((n) => new RegExp(`\\b${n}\\b`).test(fnCode));
      if (isTableAlias || referencedInFn) {
        varDeclsCode.push(code);
        for (const n of names) stage2Decls.add(n);
      }
    }
  }

  if (varDeclsCode.length === 0) return 0;
  const fullSetup = `${varDeclsCode.join("\n")}\n${fnCode}`;
  const decoderRes = evaluator.evalSnippet(`${fullSetup}\n${decoderFnName};`, {});
  if (!decoderRes.ok || typeof decoderRes.value !== "function") return 0;
  const decoderFn = decoderRes.value as (idx: number) => unknown;

  traverse(ast, {
    CallExpression(path) {
      const firstArg = path.node.arguments[0];
      if (
        path.node.callee.type === "Identifier" &&
        fnAliases.has(path.node.callee.name) &&
        path.node.arguments.length === 1 &&
        firstArg?.type === "NumericLiteral"
      ) {
        const res = decoderFn(firstArg.value);
        if (typeof res === "string") {
          path.replaceWith(t.stringLiteral(res));
          replaced += 1;
        }
      }
    },
  });

  if (replaced > 0) {
    ast.program.body = ast.program.body.filter((stmt) => {
      if (stmt.type === "FunctionDeclaration" && stmt.id && stage2Decls.has(stmt.id.name)) return false;
      if (stmt.type === "VariableDeclaration") {
        stmt.declarations = stmt.declarations.filter(
          (d) => !(d.id.type === "Identifier" && stage2Decls.has(d.id.name))
        );
        return stmt.declarations.length > 0;
      }
      return true;
    });
  }
  return replaced;
}

function nodeReferencesAny(node: t.Node, nameSet: ReadonlySet<string>): boolean {
  if (nameSet.size === 0 || !t.isExpression(node)) return false;
  let found = false;
  const wrapped = t.file(t.program([t.expressionStatement(t.cloneNode(node, true))]));
  traverse(wrapped, {
    Identifier(p) {
      if (nameSet.has(p.node.name)) {
        found = true;
        p.stop();
      }
    },
  });
  return found;
}

function isPrimitiveValue(val: unknown): val is Exclude<PrimitiveValue, bigint | undefined> {
  return val === null || typeof val === "boolean" || typeof val === "number" || typeof val === "string";
}

function evalAcrossPerturbations(
  node: t.Node,
  baseEnv: Record<string, unknown>,
  perturbedVars: ReadonlyMap<string, readonly number[]>,
  evaluator: AstEvaluator
): EvalResult<Exclude<PrimitiveValue, bigint | undefined>> {
  let firstVal: Exclude<PrimitiveValue, bigint | undefined> = null;
  let initialized = false;
  const needsTrials = nodeReferencesAny(node, new Set(perturbedVars.keys()));
  const trialCount = needsTrials ? FRAME_SEED_PERTURBATIONS.length : 1;

  for (let i = 0; i < trialCount; i += 1) {
    const env: Record<string, unknown> = { ...baseEnv };
    if (needsTrials) {
      for (const [varName, trials] of perturbedVars) {
        env[varName] = trials[i];
      }
    }
    const r = evaluator.evalAst(node, env);
    if (!r.ok) return { ok: false };
    const val = r.value;
    if (!isPrimitiveValue(val)) return { ok: false };
    if (!initialized) {
      firstVal = val;
      initialized = true;
    } else if (!Object.is(firstVal, val)) {
      return { ok: false };
    }
  }
  return initialized ? { ok: true, value: firstVal } : { ok: false };
}

function isSimpleNodeMatch(a: t.Node, b: t.Node): boolean {
  return generate(a).code === generate(b).code;
}

function simplifyMbaTernary(
  path: NodePath<t.ConditionalExpression>,
  evaluator: AstEvaluator,
  baseEnv: Record<string, unknown>
): boolean {
  const { test, consequent, alternate } = path.node;
  let symNodes: t.Node[] = [];

  if (
    test.type === "LogicalExpression" &&
    test.operator === "&&" &&
    test.left.type === "BinaryExpression" &&
    test.left.operator === "===" &&
    test.left.left.type === "UnaryExpression" &&
    test.left.left.operator === "typeof" &&
    test.left.right.type === "StringLiteral" &&
    test.left.right.value === "number" &&
    test.right.type === "BinaryExpression" &&
    test.right.operator === "===" &&
    test.right.left.type === "UnaryExpression" &&
    test.right.left.operator === "typeof" &&
    test.right.right.type === "StringLiteral" &&
    test.right.right.value === "number"
  ) {
    symNodes = [test.left.left.argument, test.right.left.argument];
  } else if (
    test.type === "BinaryExpression" &&
    test.operator === "===" &&
    test.left.type === "UnaryExpression" &&
    test.left.operator === "typeof" &&
    test.right.type === "StringLiteral" &&
    test.right.value === "number"
  ) {
    const code = generate(test.left.argument).code;
    if (/runtimeEpoch|runtimeSeed/.test(code)) return false;
    symNodes = [test.left.argument];
  } else {
    return false;
  }

  const sym0 = symNodes[0];
  const sym1 = symNodes[1];

  const subst = (expr: t.Expression): t.Expression => {
    const f = t.file(t.program([t.expressionStatement(t.cloneNode(expr, true))]));
    traverse(f, {
      enter(p) {
        if (sym0 && p.isExpression() && isSimpleNodeMatch(p.node, sym0)) {
          p.replaceWith(t.identifier("__unbla_sym0"));
          p.skip();
        } else if (sym1 && p.isExpression() && isSimpleNodeMatch(p.node, sym1)) {
          p.replaceWith(t.identifier("__unbla_sym1"));
          p.skip();
        }
      },
    });
    const st = f.program.body[0];
    return st?.type === "ExpressionStatement" ? st.expression : expr;
  };

  const cExpr = subst(consequent);
  const aExpr = subst(alternate);

  for (const [w0, w1] of WITNESS_PAIRS) {
    const env = { ...baseEnv, __unbla_sym0: w0, __unbla_sym1: w1 };
    const rc = evaluator.evalAst(cExpr, env);
    const ra = evaluator.evalAst(aExpr, env);
    if (!rc.ok || !ra.ok || typeof rc.value !== "number" || typeof ra.value !== "number") {
      return false;
    }
    const cInt = rc.value | 0;
    const aInt = ra.value | 0;
    if (cInt !== aInt && (rc.value >>> 0) !== (ra.value >>> 0)) {
      return false;
    }
  }

  path.replaceWith(alternate);
  return true;
}

function cleanControlFlowAndFrameLocals(
  ast: t.File,
  harness: BlaJsHarness,
  frameSeedVars: ReadonlyMap<string, FrameSeedInfo>
): number {
  let branchesCleaned = 0;

  traverse(ast, {
    IfStatement: {
      exit(path) {
        const test = path.node.test;
        let known: boolean | null = null;
        if (test.type === "BooleanLiteral") known = test.value;
        else if (test.type === "NumericLiteral") known = Boolean(test.value);
        if (known === null) return;

        if (!known) {
          if (path.node.alternate) {
            const stmts =
              path.node.alternate.type === "BlockStatement"
                ? path.node.alternate.body
                : [path.node.alternate];
            path.replaceWithMultiple(stmts);
          } else {
            path.remove();
          }
          branchesCleaned += 1;
        } else {
          const stmts =
            path.node.consequent.type === "BlockStatement"
              ? path.node.consequent.body
              : [path.node.consequent];
          path.replaceWithMultiple(stmts);
          branchesCleaned += 1;
        }
      },
    },
    ExpressionStatement(path) {
      const expr = path.node.expression;
      if (
        expr.type === "CallExpression" &&
        expr.callee.type === "Identifier" &&
        harness.stepperFnNames.has(expr.callee.name)
      ) {
        path.remove();
        branchesCleaned += 1;
        return;
      }
      if (
        expr.type === "LogicalExpression" &&
        expr.operator === "&&" &&
        expr.left.type === "BinaryExpression" &&
        expr.left.left.type === "UnaryExpression" &&
        expr.left.left.operator === "typeof" &&
        expr.left.left.argument.type === "Identifier" &&
        expr.right.type === "CallExpression" &&
        expr.right.callee.type === "Identifier" &&
        expr.left.left.argument.name === expr.right.callee.name &&
        harness.harnessNames.has(expr.right.callee.name)
      ) {
        path.remove();
        branchesCleaned += 1;
      }
    },
  });

  traverse(ast, {
    Program(p) {
      p.scope.crawl();
      p.stop();
    },
  });
  traverse(ast, {
    VariableDeclarator(path) {
      if (path.node.id.type === "Identifier" && frameSeedVars.has(path.node.id.name)) {
        const b = path.scope.getBinding(path.node.id.name);
        if (b && b.referencePaths.length === 0) {
          path.remove();
          branchesCleaned += 1;
        }
      }
    },
  });

  return branchesCleaned;
}

/**
 * Shared JS/TS `unbla` AST pipeline parameterized by evaluation backend.
 */
export function runJsUnblaPipeline(
  source: string,
  options: JsRecoverOptions | undefined,
  evaluator: AstEvaluator
): JsRecoveryResult {
  const filename = options?.filename ?? "module.js";
  const bindScope = stripBindScopeFromJs(source);
  const ast = parseJsAst(bindScope.code, filename);
  const strippedHoneyMap = stripHoneyJsComments(ast);
  const harness = analyzeBlaJsHarness(ast);
  const resolved = resolveHarnessConstants(ast, harness, evaluator);

  const frameSeedVars = new Map<string, FrameSeedInfo>();
  traverse(ast, {
    VariableDeclarator(p) {
      if (!p.getFunctionParent()) return;
      if (p.node.id.type === "Identifier" && p.node.init) {
        const initCode = generate(p.node.init).code;
        const readsSeed =
          (harness.runtimeEpochAliasName && initCode.includes(harness.runtimeEpochAliasName)) ||
          (harness.runtimeSeedVarName && initCode.includes(harness.runtimeSeedVarName));
        const hasShift = /<<\s*8/.test(initCode);
        if (
          p.node.id.name.startsWith("_frameSeed") ||
          (readsSeed && (hasShift || !/\b(?:require|eval|fetch)\b/.test(initCode)))
        ) {
          frameSeedVars.set(p.node.id.name, { hasShift, initNode: p.node.init });
        }
      }
    },
  });

  const baseEnv: Record<string, unknown> = {};
  const perturbedVars = new Map<string, number[]>();
  if (resolved.runtimeSeedVal !== null) {
    const seedVal = resolved.runtimeSeedVal;
    if (harness.runtimeSeedVarName) {
      baseEnv[harness.runtimeSeedVarName] = seedVal;
      if (harness.runtimeSeedHasEntropy) {
        perturbedVars.set(
          harness.runtimeSeedVarName,
          FRAME_SEED_PERTURBATIONS.map((tVal) => (seedVal ^ ((tVal & 1023) << 1)) >>> 0)
        );
      }
    }
    if (harness.runtimeEpochAliasName) {
      baseEnv[harness.runtimeEpochAliasName] = seedVal;
      if (harness.runtimeSeedHasEntropy) {
        perturbedVars.set(
          harness.runtimeEpochAliasName,
          FRAME_SEED_PERTURBATIONS.map((tVal) => (seedVal ^ ((tVal & 1023) << 1)) >>> 0)
        );
      }
    }
  }
  if (harness.matrixVarName && resolved.matrixVal !== null) {
    baseEnv[harness.matrixVarName] = resolved.matrixVal;
    perturbedVars.set(
      harness.matrixVarName,
      FRAME_SEED_PERTURBATIONS.map((tVal) => ((tVal << 1) | 1) >>> 0)
    );
  }
  if (harness.stateRingVarName && harness.latchPropName) {
    baseEnv[harness.stateRingVarName] = {
      [harness.latchPropName]: new Uint32Array(resolved.latchPair),
    };
  }
  for (const [fsName, fsInfo] of frameSeedVars) {
    if (fsInfo.hasShift) {
      if (resolved.runtimeSeedVal !== null) {
        const seedVal = resolved.runtimeSeedVal;
        perturbedVars.set(
          fsName,
          FRAME_SEED_PERTURBATIONS.map((tVal) => (seedVal ^ ((tVal & 1023) << 8)) >>> 0)
        );
      }
    } else {
      const baseEval = evaluator.evalAst(fsInfo.initNode, baseEnv);
      if (baseEval.ok && typeof baseEval.value === "number") {
        baseEnv[fsName] = baseEval.value;
      }
      const vals: number[] = [];
      let allOk = true;
      for (let i = 0; i < FRAME_SEED_PERTURBATIONS.length; i += 1) {
        const subEnv: Record<string, unknown> = { ...baseEnv };
        for (const [pName, pArr] of perturbedVars) {
          if (pName === fsName) continue;
          subEnv[pName] = pArr[i];
        }
        const ev = evaluator.evalAst(fsInfo.initNode, subEnv);
        if (!ev.ok || typeof ev.value !== "number") {
          allOk = false;
          break;
        }
        vals.push(ev.value >>> 0);
      }
      if (allOk && vals.length > 0) {
        perturbedVars.set(fsName, vals);
      }
    }
  }

  let expressionsFolded = 0;
  let mbaSimplified = 0;
  let stringsDecoded = 0;

  const runFoldPasses = (maxPasses: number): void => {
    for (let pass = 0; pass < maxPasses; pass += 1) {
      let passChanged = false;
      traverse(ast, {
        exit(path) {
          if (
            path.parent.type === "VariableDeclarator" &&
            path.parent.id.type === "Identifier" &&
            harness.harnessNames.has(path.parent.id.name)
          ) {
            return;
          }
          const n = path.node;
          if (
            n.type === "BinaryExpression" ||
            n.type === "LogicalExpression" ||
            n.type === "UnaryExpression" ||
            n.type === "ConditionalExpression" ||
            n.type === "CallExpression" ||
            n.type === "TemplateLiteral"
          ) {
            if (n.type === "UnaryExpression" && n.operator === "void") return;
            if (n.type === "UnaryExpression" && n.operator === "-" && n.argument.type === "NumericLiteral") return;
            if (n.type === "UnaryExpression" && n.operator === "!" && n.argument.type === "NumericLiteral") return;
            const isIifeStringDecoder =
              n.type === "CallExpression" && n.callee.type === "FunctionExpression";
            const ev = evalAcrossPerturbations(n, baseEnv, perturbedVars, evaluator);
            if (ev.ok) {
              const replacement =
                ev.value === null
                  ? t.nullLiteral()
                  : typeof ev.value === "boolean"
                    ? t.booleanLiteral(ev.value)
                    : typeof ev.value === "number"
                      ? t.valueToNode(ev.value)
                      : t.stringLiteral(ev.value);
              if (generate(replacement).code !== generate(n).code) {
                path.replaceWith(replacement);
                path.skip();
                expressionsFolded += 1;
                if (isIifeStringDecoder && typeof ev.value === "string") stringsDecoded += 1;
                passChanged = true;
              }
              return;
            }
            if (n.type === "TemplateLiteral" && n.expressions.length > 0) {
              let changedTpl = false;
              for (let i = 0; i < n.expressions.length; i += 1) {
                const exprNode = n.expressions[i];
                if (exprNode?.type === "StringLiteral") {
                  const mergeStr = exprNode.value;
                  const qCur = n.quasis[i];
                  const qNext = n.quasis[i + 1];
                  if (qCur && qNext) {
                    qCur.value.cooked = `${qCur.value.cooked ?? ""}${mergeStr}${qNext.value.cooked ?? ""}`;
                    qCur.value.raw += `${mergeStr.replace(/[`\\$]/g, "\\$&")}${qNext.value.raw}`;
                    n.quasis.splice(i + 1, 1);
                    n.expressions.splice(i, 1);
                    i -= 1;
                    changedTpl = true;
                  }
                }
              }
              if (changedTpl) {
                if (n.expressions.length === 0) {
                  const firstQ = n.quasis[0];
                  path.replaceWith(t.stringLiteral(firstQ?.value.cooked ?? firstQ?.value.raw ?? ""));
                }
                passChanged = true;
              }
            }
          }
        },
      });

      traverse(ast, {
        ConditionalExpression(path) {
          if (
            path.parent.type === "VariableDeclarator" &&
            path.parent.id.type === "Identifier" &&
            harness.harnessNames.has(path.parent.id.name)
          ) {
            return;
          }
          if (simplifyMbaTernary(path, evaluator, baseEnv)) {
            mbaSimplified += 1;
            passChanged = true;
          }
        },
      });

      if (!passChanged) break;
    }
  };

  runFoldPasses(3);
  let branchesCleaned = cleanControlFlowAndFrameLocals(ast, harness, frameSeedVars);

  const stage2StringsDecoded = recoverStage2EncryptedStrings(ast, evaluator);
  if (stage2StringsDecoded > 0) {
    stringsDecoded += stage2StringsDecoded;
    runFoldPasses(2);
    branchesCleaned += cleanControlFlowAndFrameLocals(ast, harness, frameSeedVars);
  }

  const { removedStatements, recoveredNames } = treeShakeTopLevelBla(ast, harness);

  let outCode = `${generate(ast, { comments: true, compact: false }).code}\n`;
  const postBs = stripBindScopeFromJs(outCode, filename);
  outCode = postBs.code;
  const totalBindScopesStripped = bindScope.strippedCount + postBs.strippedCount;
  let panelDerivesRenamed = 0;
  if (options?.canonicalizePanelDerive !== false) {
    const pd = canonicalizePanelDeriveSymbols(outCode, filename, {
      symbolMap: options?.panelDeriveMap,
    });
    outCode = pd.code;
    panelDerivesRenamed = pd.renames.length;
  }
  let polishStats: JsPolishStats | null = null;
  if (options?.polish === true) {
    const pol = polishRecoveredJs(outCode, { ...options.polishOptions, filename });
    outCode = pol.code;
    polishStats = pol.stats;
  }
  return {
    strategy: evaluator.name,
    code: outCode,
    diagnostics: {
      bytesBefore: Buffer.byteLength(source, "utf8"),
      bytesAfter: Buffer.byteLength(outCode, "utf8"),
      bindScopesStripped: totalBindScopesStripped,
      runtimeSeedResolved: resolved.runtimeSeedVal,
      corpusDigestResolved: resolved.corpusDigestVal,
      latchInvariantByte: resolved.latchByte,
      expressionsFolded,
      mbaSimplified,
      stringsDecoded,
      branchesCleaned,
      removedTopStatements: removedStatements,
      recoveredNames,
      panelDerivesRenamed,
      polishStats,
      strippedHoneySourceMap: strippedHoneyMap,
    },
  };
}
