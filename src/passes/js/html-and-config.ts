import type { HtmlBundleOptions, HtmlBundleResult } from "../../core/types.js";
import { parseJsAst, traverse } from "./js-ast-shared.js";
import { hybridRecoverJs } from "./js-strategy-hybrid.js";
import { staticRecoverJs } from "./js-strategy-static.js";
import {
  stripBindScopeFromJs,
  canonicalizePanelDeriveSymbols,
  polishRecoveredJs,
  isBlaPrngIdentifier,
} from "./js-post-polish.js";

export { stripBindScopeFromJs, canonicalizePanelDeriveSymbols, polishRecoveredJs };

const SCRIPT_TAG_EXEC_TYPES = new Set([
  "",
  "module",
  "text/javascript",
  "application/javascript",
  "text/ecmascript",
  "application/ecmascript",
]);

/**
 * Unbla HTML Bundle: locates executable `<script>` blocks, strips `bind-scope`, runs JS recovery,
 * canonicalizes `_blaPd_*`, and optionally applies JS-4 polish.
 */
export function unblaHtmlBundle(htmlText: string, options: HtmlBundleOptions = {}): HtmlBundleResult {
  const jsMode = options.strategy === "static" ? staticRecoverJs : hybridRecoverJs;
  let scriptsRecovered = 0;
  let scriptsFailed = 0;
  let bindScopesStripped = 0;
  let panelDerivesRenamed = 0;

  const outHtml = htmlText.replace(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi, (full, attrs: string, body: string) => {
    if (!body.trim()) return full;
    if (/\bsrc\s*=/i.test(attrs) && body.trim().length === 0) return full;
    const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const rawType = (typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? "").trim().toLowerCase();
    if (!SCRIPT_TAG_EXEC_TYPES.has(rawType)) return full;

    try {
      const bs = stripBindScopeFromJs(body);
      bindScopesStripped += bs.strippedCount;
      const jsRes = jsMode(bs.code, {
        filename: rawType === "module" ? "inline.mjs" : "inline.js",
        canonicalizePanelDerive: false,
      });
      const pd = canonicalizePanelDeriveSymbols(jsRes.code, "inline.js", {
        symbolMap: options.panelDeriveMap,
      });
      panelDerivesRenamed += pd.renames.length;
      const polished =
        options.polish === true
          ? polishRecoveredJs(pd.code, options.polishOptions).code
          : pd.code;
      scriptsRecovered += 1;
      return `<script${attrs}>\n${polished.trimEnd()}\n</script>`;
    } catch {
      scriptsFailed += 1;
      return full;
    }
  });

  return {
    html: outHtml,
    stats: {
      bytesBefore: Buffer.byteLength(htmlText, "utf8"),
      bytesAfter: Buffer.byteLength(outHtml, "utf8"),
      scriptsRecovered,
      scriptsFailed,
      bindScopesStripped,
      panelDerivesRenamed,
    },
  };
}

/**
 * Cross-module WASM export hint extractor from companion JS/TS glue code.
 */
export function extractWasmExportHintsFromJs(jsSource: string, filename = "glue.js"): Record<string, string> {
  const hints: Record<string, string> = {};
  const localToOps = new Map<string, string>();
  const ast = parseJsAst(jsSource, filename);

  const isUsefulTargetName = (name: string): boolean =>
    typeof name === "string" &&
    name.length > 0 &&
    !/^ops_[0-9a-f]{4}_/.test(name) &&
    !/^v\d+$/.test(name) &&
    !isBlaPrngIdentifier(name);

  traverse(ast, {
    ObjectPattern(p) {
      for (const prop of p.node.properties) {
        if (
          prop.type === "ObjectProperty" &&
          prop.key.type === "Identifier" &&
          /^ops_[0-9a-f]{4}_/.test(prop.key.name) &&
          prop.value.type === "Identifier" &&
          prop.value.name !== prop.key.name
        ) {
          localToOps.set(prop.value.name, prop.key.name);
          if (isUsefulTargetName(prop.value.name)) {
            hints[prop.key.name] = prop.value.name;
          }
        }
      }
    },
    VariableDeclarator(p) {
      if (
        p.node.id.type === "Identifier" &&
        p.node.init?.type === "MemberExpression" &&
        !p.node.init.computed &&
        p.node.init.property.type === "Identifier" &&
        /^ops_[0-9a-f]{4}_/.test(p.node.init.property.name)
      ) {
        localToOps.set(p.node.id.name, p.node.init.property.name);
        if (isUsefulTargetName(p.node.id.name)) {
          hints[p.node.init.property.name] = p.node.id.name;
        }
      }
    },
    FunctionDeclaration(p) {
      if (!p.node.id || !p.node.body || p.node.body.body.length !== 1) return;
      const st = p.node.body.body[0];
      if (
        st?.type === "ReturnStatement" &&
        st.argument?.type === "CallExpression" &&
        st.argument.callee.type === "MemberExpression" &&
        st.argument.callee.property.type === "Identifier" &&
        /^ops_[0-9a-f]{4}_/.test(st.argument.callee.property.name)
      ) {
        if (isUsefulTargetName(p.node.id.name)) {
          hints[st.argument.callee.property.name] = p.node.id.name;
        }
      }
    },
  });

  traverse(ast, {
    ObjectProperty(p) {
      if (
        !p.node.computed &&
        p.node.key.type === "Identifier" &&
        p.node.value.type === "Identifier"
      ) {
        const opsName = localToOps.get(p.node.value.name);
        if (opsName && !hints[opsName] && isUsefulTargetName(p.node.key.name)) {
          hints[opsName] = p.node.key.name;
        }
      }
    },
    AssignmentExpression(p) {
      if (
        p.node.left.type === "MemberExpression" &&
        !p.node.left.computed &&
        p.node.left.property.type === "Identifier" &&
        p.node.right.type === "Identifier"
      ) {
        const opsName = localToOps.get(p.node.right.name);
        if (opsName && !hints[opsName] && isUsefulTargetName(p.node.left.property.name)) {
          hints[opsName] = p.node.left.property.name;
        }
      }
    },
  });

  return hints;
}
