import * as t from "@babel/types";
import type { JsPolishOptions, JsPolishStats } from "../../core/types.js";
import { parseJsAst, traverse, generate } from "./js-ast-shared.js";

const BLA_SCRAMBLED_COMMENT_RE =
  /^\s*(?:(?:normalize|validate|reconcile|flush|resolve|coalesce|dispatch|rebalance|prefetch|memoize|serialize|throttle|sanitize|reindex|warm|drain)\s+the\s+(?:payload|request|response|session|token bucket|cache entry|buffer|config|handler|context|record|batch|queue|stream|manifest|descriptor|frame|chunk|index|snapshot)\b|(?:payload|request|response|session|token bucket|cache entry|buffer|config|handler|context|record|batch|queue|stream|manifest|descriptor|frame|chunk|index|snapshot)\s+(?:path:|—)|TODO\([0-9a-f]{4}\):|(?:reconcile session epoch|derive ledger digest|normalize envelope frame|hydrate runtime cache|project quota policy)\s*\([0-9a-f]{6}\)|(?:runtime attestation boundary|sealed execution checkpoint|attestation handshake marker|runtime integrity checkpoint|sealed state reconciliation point|enclave transition boundary|attestation epoch marker|sealed runtime checkpoint|attested transition boundary|Must preserve exact round count|Fallback reconciliation path when warm snapshot|Keep 32-bit unsigned mix width|Guard protects against re-entrant microtask flush))/i;

const PRNG_MULTIWORD_IDENT_RE =
  /^[a-z]{3,14}(?:[A-Z][a-z]{2,14}){2,}(?:Mgr|Ctx|Cfg|Spec|Impl|View|Ref|Ops|Pool|Node|Slot|Edge|Tree|Queue|Graph|Stack|Shard|Lease|Epoch|Digest|Sample|Vector|Matrix|Router|Bridge|Handle|Buffer|Client|Worker|Service|Channel|Gateway|Manifest|Registry|Envelope|Policy|Ticket|Quota|Claim|Stream|Frame|Cache|Entry|Block|Record|Token|Index)[A-Z0-9][a-z0-9]{2,5}$/;

export function isBlaPrngIdentifier(name: string): boolean {
  if (typeof name !== "string" || /^_bla/.test(name)) return false;
  return (
    PRNG_MULTIWORD_IDENT_RE.test(name) ||
    (/^[a-z]{3,}(?:[A-Z][a-z]+)+[A-Z0-9][a-z0-9]{2,4}$/.test(name) && name.length >= 16) ||
    /^_[a-z]{3,}[A-Z][a-z]+(?:[A-Za-z]*[0-9]{1,3})?[a-z0-9]{2,4}$/.test(name) ||
    /^\$[a-z0-9]{2}[A-Z][a-z]+[A-Z][a-z]+[A-Z0-9][a-z0-9]{2,5}$/.test(name) ||
    /^[a-z]{3,12}_[a-z]{3,12}_[a-z0-9_]{3,20}_[0-9a-z]{3,5}$/.test(name) ||
    (/^[A-Z][a-z]{2,14}[A-Z][a-z]{2,14}[A-Z0-9][a-z0-9]{2,4}$/.test(name) && /\d/.test(name))
  );
}

/**
 * Strip `BLA_BIND_SCOPE_CHECK` header contract snippets injected by `bla bind-scope`.
 */
export function stripBindScopeFromJs(
  source: string,
  filename = "module.js"
): { readonly code: string; readonly strippedCount: number } {
  let strippedCount = 0;
  let out = source;
  const markerComment = "/* BLA_BIND_SCOPE_CHECK";
  while (out.includes(markerComment) || out.includes("(function BLA_BIND_SCOPE_CHECK()")) {
    const startIdx = out.includes(markerComment)
      ? out.indexOf(markerComment)
      : out.indexOf("(function BLA_BIND_SCOPE_CHECK()");
    const iife = out.indexOf("(function BLA_BIND_SCOPE_CHECK()", startIdx);
    if (startIdx < 0 || iife < 0) break;
    const endIdx = out.indexOf("})();", iife);
    if (endIdx < 0) break;
    const cutEnd = endIdx + "})();".length + (out[endIdx + 5] === "\n" ? 1 : 0);
    out = out.slice(0, startIdx) + out.slice(cutEnd);
    strippedCount += 1;
  }

  if (out.includes("bla-bind-scope/v1") || out.includes("BLA bind-scope:")) {
    try {
      const ast = parseJsAst(out, filename);
      let astStripped = 0;
      const isBindScopeIife = (stmt: t.Statement): boolean => {
        if (stmt.type !== "ExpressionStatement") return false;
        let expr: t.Expression = stmt.expression;
        if (expr.type === "UnaryExpression" && expr.operator === "!") expr = expr.argument;
        if (expr.type !== "CallExpression" || expr.arguments.length !== 0) return false;
        if (expr.callee.type !== "FunctionExpression" && expr.callee.type !== "ArrowFunctionExpression") {
          return false;
        }
        let hasSchema = false;
        let hasThrowPrefix = false;
        const wrapped = t.file(t.program([t.expressionStatement(t.cloneNode(expr.callee, true))]));
        traverse(wrapped, {
          StringLiteral(p) {
            if (p.node.value === "bla-bind-scope/v1") hasSchema = true;
            if (p.node.value.startsWith("BLA bind-scope:")) hasThrowPrefix = true;
          },
        });
        return hasSchema && hasThrowPrefix;
      };

      const filtered: t.Statement[] = [];
      for (const stmt of ast.program.body) {
        if (isBindScopeIife(stmt)) {
          astStripped += 1;
          strippedCount += 1;
          const prev = filtered[filtered.length - 1];
          if (prev?.type === "EmptyStatement") {
            filtered.pop();
          }
          continue;
        }
        filtered.push(stmt);
      }
      if (astStripped > 0) {
        ast.program.body = filtered;
        out = `${generate(ast, { comments: true, compact: false }).code}\n`;
      }
    } catch {
      // ignore fallback parse error
    }
  }
  return { code: out, strippedCount };
}

export interface PanelDeriveOptions {
  readonly symbolMap?: Map<string, string>;
  readonly publicStartIdx?: number;
  readonly localStartIdx?: number;
  readonly renameExports?: boolean;
}

/**
 * Normalize one-way scrubbed panel derive symbols (`_blaPd_<10hex>`, `_blaPdLocal_<10hex>`).
 */
export function canonicalizePanelDeriveSymbols(
  source: string,
  filename = "module.js",
  options: PanelDeriveOptions = {}
): { readonly code: string; readonly renames: Array<{ readonly from: string; readonly to: string }> } {
  if (!/_blaPd(?:Local)?_[0-9a-f]{10}\b/i.test(source)) {
    return { code: source, renames: [] };
  }
  const ast = parseJsAst(source, filename);
  const symbolMap = options.symbolMap instanceof Map ? options.symbolMap : new Map<string, string>();
  const renames: Array<{ readonly from: string; readonly to: string }> = [];
  let publicIdx = options.publicStartIdx ?? 1;
  let localIdx = options.localStartIdx ?? 1;

  const allocName = (orig: string, isLocal: boolean, scope: { hasBinding(name: string): boolean } | undefined): string => {
    const existing = symbolMap.get(orig);
    if (existing) return existing;
    let candidate: string;
    do {
      candidate = isLocal ? `panelDeriveLocal_${localIdx++}` : `panelDerive_${publicIdx++}`;
    } while (scope?.hasBinding(candidate) || [...symbolMap.values()].includes(candidate));
    symbolMap.set(orig, candidate);
    return candidate;
  };

  traverse(ast, {
    Program(path) {
      const bindings = Object.keys(path.scope.bindings);
      for (const name of bindings) {
        if (/^_blaPd_[0-9a-f]{10}$/i.test(name)) {
          const candidate = allocName(name, false, path.scope);
          path.scope.rename(name, candidate);
          renames.push({ from: name, to: candidate });
        } else if (/^_blaPdLocal_[0-9a-f]{10}$/i.test(name)) {
          const candidate = allocName(name, true, path.scope);
          path.scope.rename(name, candidate);
          renames.push({ from: name, to: candidate });
        }
      }
      path.stop();
    },
  });

  if (options.renameExports !== false) {
    traverse(ast, {
      ExportSpecifier(p) {
        const exp = p.node.exported;
        if (exp.type === "Identifier" && /^_blaPd(?:Local)?_[0-9a-f]{10}$/i.test(exp.name)) {
          const orig = exp.name;
          exp.name = allocName(orig, orig.startsWith("_blaPdLocal_"), p.scope);
          if (!renames.some((r) => r.from === orig)) {
            renames.push({ from: orig, to: exp.name });
          }
        }
      },
      ImportSpecifier(p) {
        const imp = p.node.imported;
        if (imp.type === "Identifier" && /^_blaPd(?:Local)?_[0-9a-f]{10}$/i.test(imp.name)) {
          const orig = imp.name;
          imp.name = allocName(orig, orig.startsWith("_blaPdLocal_"), p.scope);
          if (!renames.some((r) => r.from === orig)) {
            renames.push({ from: orig, to: imp.name });
          }
        }
      },
      MemberExpression(p) {
        if (!p.node.computed && p.node.property.type === "Identifier") {
          const prop = p.node.property.name;
          if (/^_blaPd(?:Local)?_[0-9a-f]{10}$/i.test(prop)) {
            p.node.property.name = allocName(prop, prop.startsWith("_blaPdLocal_"), p.scope);
            if (!renames.some((r) => r.from === prop)) {
              renames.push({ from: prop, to: p.node.property.name });
            }
          }
        }
      },
    });

    const body = ast.program.body;
    for (let i = 1; i < body.length; i += 1) {
      const prev = body[i - 1];
      const cur = body[i];
      if (
        prev?.type === "FunctionDeclaration" &&
        prev.id &&
        cur?.type === "ExportNamedDeclaration" &&
        !cur.source &&
        !cur.declaration &&
        cur.specifiers.length === 1 &&
        cur.specifiers[0]?.type === "ExportSpecifier" &&
        cur.specifiers[0].local.type === "Identifier" &&
        cur.specifiers[0].local.name === prev.id.name &&
        cur.specifiers[0].exported.type === "Identifier" &&
        cur.specifiers[0].exported.name === prev.id.name
      ) {
        body[i - 1] = t.exportNamedDeclaration(prev, []);
        body.splice(i, 1);
        i -= 1;
      }
    }
  }

  if (renames.length === 0) return { code: source, renames };
  return { code: `${generate(ast, { comments: true }).code}\n`, renames };
}

export interface ExtendedPolishOptions extends JsPolishOptions {
  readonly stripScrambledComments?: boolean;
  readonly collapseSingleReturnArrows?: boolean;
  readonly renamePrngLocals?: boolean;
}

/**
 * Strategy JS-4 (Optional Post-Recovery Semantic Polish).
 */
export function polishRecoveredJs(
  source: string,
  options: ExtendedPolishOptions = {}
): { readonly code: string; readonly stats: JsPolishStats } {
  const stripScrambledComments = options.stripScrambledComments ?? true;
  const collapseSingleReturnArrows = options.collapseSingleReturnArrows ?? true;
  const renamePrngLocals = options.renamePrngLocals ?? true;

  const ast = parseJsAst(source, options.filename ?? "module.js");
  let commentsStripped = 0;
  let arrowsSimplified = 0;
  let localsNormalized = 0;

  if (stripScrambledComments) {
    const filterComments = (list: t.Comment[] | null | undefined): t.Comment[] | undefined => {
      if (!Array.isArray(list)) return list ?? undefined;
      return list.filter((c) => {
        if (BLA_SCRAMBLED_COMMENT_RE.test(c.value.trim())) {
          commentsStripped += 1;
          return false;
        }
        return true;
      });
    };
    traverse(ast, {
      enter(p) {
        if (p.node.leadingComments) p.node.leadingComments = filterComments(p.node.leadingComments) ?? null;
        if (p.node.trailingComments) p.node.trailingComments = filterComments(p.node.trailingComments) ?? null;
        if (p.node.innerComments) p.node.innerComments = filterComments(p.node.innerComments) ?? null;
      },
    });
    if (ast.comments) ast.comments = filterComments(ast.comments) ?? null;
  }

  if (collapseSingleReturnArrows) {
    traverse(ast, {
      ArrowFunctionExpression(p) {
        if (p.node.body.type === "BlockStatement" && p.node.body.body.length === 1) {
          const onlyStmt = p.node.body.body[0];
          if (onlyStmt?.type === "ReturnStatement" && onlyStmt.argument) {
            p.node.body = onlyStmt.argument;
            arrowsSimplified += 1;
          }
        }
      },
    });
  }

  if (renamePrngLocals) {
    traverse(ast, {
      "FunctionDeclaration|FunctionExpression|ArrowFunctionExpression"(p) {
        let localCount = 0;
        for (const [name, binding] of Object.entries(p.scope.bindings)) {
          if (binding.kind === "param") continue;
          if (isBlaPrngIdentifier(name)) {
            let next: string;
            do {
              next = `v${localCount++}`;
            } while (p.scope.hasBinding(next));
            p.scope.rename(name, next);
            localsNormalized += 1;
          }
        }
      },
    });
  }

  const out = `${generate(ast, { comments: true, compact: false }).code}\n`;
  return {
    code: out,
    stats: { commentsStripped, arrowsSimplified, localsNormalized },
  };
}
