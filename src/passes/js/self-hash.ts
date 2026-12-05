import crypto from "node:crypto";
import path from "node:path";
import vm from "node:vm";
import * as t from "@babel/types";
import type { SelfHashFoldResult } from "../../core/types.js";
import { parseJsAst, traverse, generate } from "./js-ast-shared.js";

const ALLOWED_MODULES = new Set([
  "fs",
  "node:fs",
  "path",
  "node:path",
  "crypto",
  "node:crypto",
]);

const FORBIDDEN_GLOBALS = new Set([
  "process",
  "globalThis",
  "global",
  "window",
  "eval",
  "Function",
  "fetch",
  "XMLHttpRequest",
  "WebSocket",
  "child_process",
  "net",
  "http",
  "https",
  "dgram",
  "Date",
  "performance",
]);

const SAFE_MATH_PROPS: Record<string, unknown> = {};
for (const k of Object.getOwnPropertyNames(Math)) {
  if (k !== "random") {
    SAFE_MATH_PROPS[k] = Reflect.get(Math, k);
  }
}
const SAFE_MATH = Object.freeze(SAFE_MATH_PROPS);

export function sha256Hex(buffer: Buffer): string {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function normalizeRel(relPath: string): string {
  const s = String(relPath ?? "").replace(/\\/g, "/").replace(/^\/+/, "");
  return path.posix.normalize(s === "" ? "." : s);
}

interface SandboxReadOpts {
  readonly encoding?: BufferEncoding;
}

function createVirtualSandbox(relPath: string, preCleanFiles: ReadonlyMap<string, Buffer>) {
  const normSelf = normalizeRel(relPath);
  const vFilename = `/${normSelf}`;
  const vDirname = path.posix.dirname(vFilename);
  const readPaths = new Set<string>();

  const resolveVirtualPath = (p: unknown): string => {
    const raw = String(p ?? "").replace(/\\/g, "/");
    const abs = raw.startsWith("/") ? path.posix.normalize(raw) : path.posix.resolve(vDirname, raw);
    return abs.replace(/^\/+/, "");
  };

  const vfs = {
    readFileSync(p: unknown, opts?: BufferEncoding | SandboxReadOpts): string | Buffer {
      const target = resolveVirtualPath(p);
      const buf = preCleanFiles.get(target);
      if (!buf) {
        const err = new Error(`ENOENT: pre-clean snapshot missing '${target}'`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      }
      readPaths.add(target);
      const enc =
        typeof opts === "string"
          ? opts
          : opts && typeof opts.encoding === "string"
            ? opts.encoding
            : null;
      return enc ? buf.toString(enc) : Buffer.from(buf);
    },
    existsSync(p: unknown): boolean {
      return preCleanFiles.has(resolveVirtualPath(p));
    },
    statSync(p: unknown): { readonly size: number; isFile(): boolean; isDirectory(): boolean } {
      const target = resolveVirtualPath(p);
      const buf = preCleanFiles.get(target);
      if (!buf) throw new Error(`ENOENT: '${target}'`);
      readPaths.add(target);
      return { size: buf.length, isFile: () => true, isDirectory: () => false };
    },
  };

  const vpath: Record<string, unknown> = {
    sep: "/",
    delimiter: ":",
    join: (...parts: unknown[]) => path.posix.join(...parts.map((s) => String(s).replace(/\\/g, "/"))),
    resolve: (...parts: unknown[]) => {
      const norm = parts.map((s) => String(s).replace(/\\/g, "/"));
      const first = norm[0];
      if (!first || !first.startsWith("/")) {
        return path.posix.resolve(vDirname, ...norm);
      }
      return path.posix.resolve(...norm);
    },
    dirname: path.posix.dirname,
    basename: path.posix.basename,
    extname: path.posix.extname,
    normalize: path.posix.normalize,
    relative: path.posix.relative,
    isAbsolute: (p: unknown) => String(p).startsWith("/"),
  };
  vpath.posix = vpath;

  const vcrypto = {
    createHash: crypto.createHash,
    createHmac: crypto.createHmac,
  };

  const sandboxRequire = (specifier: string): unknown => {
    if (!ALLOWED_MODULES.has(specifier)) {
      throw new Error(`Disallowed require in self-hash sandbox: ${specifier}`);
    }
    const base = specifier.replace(/^node:/, "");
    if (base === "fs") return vfs;
    if (base === "path") return vpath;
    return vcrypto;
  };

  const globals: Record<string, unknown> = {
    Buffer,
    Uint8Array,
    Uint16Array,
    Uint32Array,
    Int32Array,
    Array,
    Object,
    String,
    Number,
    Boolean,
    TextEncoder,
    TextDecoder,
    JSON,
    Map,
    Set,
    parseInt,
    parseFloat,
    isNaN,
    Math: SAFE_MATH,
    __filename: vFilename,
    __dirname: vDirname,
    require: sandboxRequire,
    console: { log() {}, warn() {}, error() {} },
  };

  return { globals, readPaths };
}

function getLhsRootIdentifier(node: t.LVal | t.OptionalMemberExpression): t.Identifier | null {
  let cur: t.Node = node;
  while (t.isMemberExpression(cur)) cur = cur.object;
  return t.isIdentifier(cur) ? cur : null;
}

interface SafetyScan {
  readonly refs: Set<string>;
  readonly unsafe: boolean;
  readonly touchesRequireOrFs: boolean;
}

function collectAstIdsAndSafety(node: t.Node): SafetyScan {
  const refs = new Set<string>();
  let unsafe = false;
  let touchesRequireOrFs = false;

  const wrappedStmt = t.isStatement(node)
    ? node
    : t.isExpression(node)
      ? t.expressionStatement(node)
      : null;
  if (!wrappedStmt) return { refs, unsafe: true, touchesRequireOrFs };

  const tempFile = t.file(t.program([wrappedStmt]));
  traverse(tempFile, {
    ReferencedIdentifier(p) {
      const name = p.node.name;
      if (FORBIDDEN_GLOBALS.has(name)) {
        unsafe = true;
        p.stop();
        return;
      }
      if (name === "readFileSync" || name === "require") touchesRequireOrFs = true;
      if (!p.scope.hasBinding(name)) refs.add(name);
    },
    MemberExpression(p) {
      if (t.isIdentifier(p.node.object, { name: "Math" }) && t.isIdentifier(p.node.property, { name: "random" })) {
        unsafe = true;
        p.stop();
      } else if (
        t.isIdentifier(p.node.property, { name: "readFileSync" }) ||
        t.isIdentifier(p.node.property, { name: "statSync" })
      ) {
        touchesRequireOrFs = true;
      }
    },
    CallExpression(p) {
      if (t.isIdentifier(p.node.callee, { name: "require" }) && p.node.arguments.length === 1) {
        const arg = p.node.arguments[0];
        if (!t.isStringLiteral(arg) || !ALLOWED_MODULES.has(arg.value)) {
          unsafe = true;
          p.stop();
        } else {
          touchesRequireOrFs = true;
        }
      }
    },
    AssignmentExpression(p) {
      const root = getLhsRootIdentifier(p.node.left);
      if (root && !p.scope.hasBinding(root.name)) {
        unsafe = true;
        p.stop();
      }
    },
    UpdateExpression(p) {
      if (t.isIdentifier(p.node.argument) && !p.scope.hasBinding(p.node.argument.name)) {
        unsafe = true;
        p.stop();
      }
    },
  });

  return { refs, unsafe, touchesRequireOrFs };
}

function importToCjsCode(decl: t.ImportDeclaration): string | null {
  const src = decl.source.value;
  if (!ALLOWED_MODULES.has(src)) return null;
  const spec = JSON.stringify(src);
  const lines: string[] = [];
  for (const s of decl.specifiers) {
    if (t.isImportDefaultSpecifier(s) || t.isImportNamespaceSpecifier(s)) {
      lines.push(`const ${s.local.name} = require(${spec});`);
    } else if (t.isImportSpecifier(s)) {
      const imp = t.isIdentifier(s.imported) ? s.imported.name : s.imported.value;
      lines.push(`const ${s.local.name} = require(${spec}).${imp};`);
    }
  }
  return lines.join("\n");
}

function valueToAstNode(val: unknown): t.Expression | null {
  if (typeof val === "string") return t.stringLiteral(val);
  if (typeof val === "number" && Number.isFinite(val)) {
    return val < 0 ? t.unaryExpression("-", t.numericLiteral(-val)) : t.numericLiteral(val);
  }
  if (typeof val === "boolean") return t.booleanLiteral(val);
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    const hex = Buffer.from(val).toString("hex");
    return t.callExpression(
      t.memberExpression(t.identifier("Buffer"), t.identifier("from")),
      [t.stringLiteral(hex), t.stringLiteral("hex")]
    );
  }
  return null;
}

interface TopBindingEntry extends SafetyScan {
  readonly idx: number;
  readonly code: string;
}

function buildTopBindings(programBody: readonly t.Statement[]): Map<string, TopBindingEntry> {
  const bindings = new Map<string, TopBindingEntry>();
  for (let i = 0; i < programBody.length; i += 1) {
    const st = programBody[i];
    if (!st) continue;
    const unwrapped = t.isExportNamedDeclaration(st) && st.declaration ? st.declaration : st;
    if (t.isImportDeclaration(unwrapped)) {
      const cjs = importToCjsCode(unwrapped);
      if (!cjs) continue;
      for (const s of unwrapped.specifiers) {
        bindings.set(s.local.name, {
          idx: i,
          code: cjs,
          refs: new Set(),
          unsafe: false,
          touchesRequireOrFs: true,
        });
      }
    } else if (t.isFunctionDeclaration(unwrapped) && unwrapped.id) {
      const info = collectAstIdsAndSafety(t.cloneNode(unwrapped, true));
      bindings.set(unwrapped.id.name, {
        idx: i,
        code: generate(unwrapped).code,
        ...info,
      });
    } else if (t.isVariableDeclaration(unwrapped)) {
      for (const d of unwrapped.declarations) {
        if (!d.init) continue;
        const single = t.variableDeclaration(unwrapped.kind, [t.cloneNode(d, true)]);
        const info = collectAstIdsAndSafety(single);
        const code = generate(single).code;
        for (const id of Object.keys(t.getBindingIdentifiers(d.id))) {
          bindings.set(id, { idx: i, code, ...info });
        }
      }
    }
  }
  return bindings;
}

function resolveClosureCode(
  initialRefs: ReadonlySet<string>,
  bindings: ReadonlyMap<string, TopBindingEntry>
): { readonly code: string; readonly touchesFs: boolean } | null {
  const chosen = new Map<number, TopBindingEntry>();
  const stack = [...initialRefs];
  while (stack.length > 0) {
    const name = stack.pop();
    if (!name) continue;
    const b = bindings.get(name);
    if (!b) continue;
    if (b.unsafe) return null;
    if (chosen.has(b.idx)) continue;
    chosen.set(b.idx, b);
    for (const r of b.refs) stack.push(r);
  }
  const ordered = [...chosen.entries()].sort((a, b) => a[0] - b[0]);
  return {
    code: ordered.map(([, b]) => b.code).join("\n"),
    touchesFs: ordered.some(([, b]) => b.touchesRequireOrFs),
  };
}

type SandboxEvalResult =
  | { readonly ok: false }
  | { readonly ok: true; readonly astVal: t.Expression; readonly readFiles: string[] };

function evalInSelfHashSandbox(
  snippet: string,
  relPath: string,
  preCleanFiles: ReadonlyMap<string, Buffer>,
  modifiedSet: ReadonlySet<string>
): SandboxEvalResult {
  const { globals, readPaths } = createVirtualSandbox(relPath, preCleanFiles);
  try {
    const ctx = vm.createContext(globals);
    const val: unknown = vm.runInContext(snippet, ctx, { timeout: 50 });
    if (readPaths.size === 0) return { ok: false };
    const touchedModified = [...readPaths].some((p) => modifiedSet.has(p));
    if (!touchedModified) return { ok: false };
    const astVal = valueToAstNode(val);
    if (!astVal) return { ok: false };
    return { ok: true, astVal, readFiles: [...readPaths] };
  } catch {
    return { ok: false };
  }
}

export interface ExtendedSelfHashFoldResult extends SelfHashFoldResult {
  readonly preservedEntries: Array<
    | { readonly kind: "function"; readonly name: string; readonly files: string[] }
    | { readonly kind: "inline-digest"; readonly files: string[] }
  >;
}

/**
 * Fold pure self-hash computations over files modified by unbla to their
 * pre-unbla raw-byte digests using an isolated read-only fs/path/crypto VM sandbox.
 */
export function preserveSelfHashesInJs(
  code: string,
  relPath: string,
  preCleanFiles: ReadonlyMap<string, Buffer>,
  modifiedSet: ReadonlySet<string>
): ExtendedSelfHashFoldResult {
  if (preCleanFiles.size === 0 || modifiedSet.size === 0) {
    return { code, preservedCount: 0, preservedEntries: [] };
  }

  let ast: t.File;
  try {
    ast = parseJsAst(code, relPath);
  } catch {
    return { code, preservedCount: 0, preservedEntries: [] };
  }

  const topBindings = buildTopBindings(ast.program.body);
  const preservedEntries: ExtendedSelfHashFoldResult["preservedEntries"] = [];
  const foldedFnNames = new Set<string>();

  for (const rawSt of ast.program.body) {
    const st = t.isExportNamedDeclaration(rawSt) && rawSt.declaration ? rawSt.declaration : rawSt;
    let fnNode: t.FunctionDeclaration | t.FunctionExpression | t.ArrowFunctionExpression | null = null;
    let fnName: string | null = null;
    if (t.isFunctionDeclaration(st) && st.id && st.params.length === 0 && !st.async && !st.generator) {
      fnNode = st;
      fnName = st.id.name;
    } else if (t.isVariableDeclaration(st) && st.declarations.length === 1) {
      const d = st.declarations[0];
      if (
        d &&
        t.isIdentifier(d.id) &&
        (t.isFunctionExpression(d.init) || t.isArrowFunctionExpression(d.init)) &&
        d.init.params.length === 0 &&
        !d.init.async &&
        !d.init.generator
      ) {
        fnNode = d.init;
        fnName = d.id.name;
      }
    }
    if (!fnNode || !fnName) continue;

    const info = collectAstIdsAndSafety(t.cloneNode(fnNode, true));
    if (info.unsafe) continue;
    const closure = resolveClosureCode(info.refs, topBindings);
    if (!closure) continue;
    if (!info.touchesRequireOrFs && !closure.touchesFs) continue;

    const fnSrc = t.isFunctionDeclaration(fnNode)
      ? generate(fnNode).code
      : `const ${fnName} = ${generate(fnNode).code};`;
    const snippet = `${closure.code}\n;(function(){ ${fnSrc} return ${fnName}(); })();`;
    const ev = evalInSelfHashSandbox(snippet, relPath, preCleanFiles, modifiedSet);
    if (!ev.ok) continue;

    const retStmt = t.returnStatement(ev.astVal);
    t.addComment(retStmt, "leading", ` preserved pre-unbla self-hash over ${ev.readFiles.length} file(s)`, false);
    if (t.isArrowFunctionExpression(fnNode) && !t.isBlockStatement(fnNode.body)) {
      fnNode.body = ev.astVal;
    } else {
      fnNode.body = t.blockStatement([retStmt]);
    }
    foldedFnNames.add(fnName);
    preservedEntries.push({ kind: "function", name: fnName, files: ev.readFiles });
  }

  traverse(ast, {
    CallExpression(p) {
      if (!t.isMemberExpression(p.node.callee) || !t.isIdentifier(p.node.callee.property, { name: "digest" })) {
        return;
      }
      const enclFn = p.getFunctionParent();
      if (enclFn && t.isFunctionDeclaration(enclFn.node) && enclFn.node.id && foldedFnNames.has(enclFn.node.id.name)) {
        return;
      }
      const info = collectAstIdsAndSafety(t.cloneNode(p.node, true));
      if (info.unsafe || !info.touchesRequireOrFs) return;
      const closure = resolveClosureCode(info.refs, topBindings);
      if (!closure) return;

      const exprCode = generate(p.node).code;
      const snippet = `${closure.code}\n;(${exprCode})`;
      const ev = evalInSelfHashSandbox(snippet, relPath, preCleanFiles, modifiedSet);
      if (!ev.ok) return;

      t.addComment(ev.astVal, "leading", ` preserved pre-unbla self-hash`, false);
      p.replaceWith(ev.astVal);
      preservedEntries.push({ kind: "inline-digest", files: ev.readFiles });
    },
  });

  if (preservedEntries.length === 0) {
    return { code, preservedCount: 0, preservedEntries };
  }

  return {
    code: generate(ast).code,
    preservedCount: preservedEntries.length,
    preservedEntries,
  };
}
