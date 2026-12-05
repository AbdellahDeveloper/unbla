import type { JsRecoverOptions, JsRecoveryResult } from "../../core/types.js";

/**
 * Strategy JS-1: Naive pattern/regex/signature stripper (strawman baseline).
 */
export function naiveStripJs(source: string, _options: JsRecoverOptions = {}): JsRecoveryResult {
  let out = source;

  out = out.replace(/^\/\/\s*@ts-nocheck\s*\r?\n/gm, "");
  out = out.replace(/^\/\/#\s*sourceMappingURL=.*$/gm, "");
  out = out.replace(/^import\s+["']data:text\/javascript,[^"']+["'];?\r?\n?/gm, "");

  const lines = out.split(/\r?\n/);
  const filtered = lines.filter((line) => {
    if (/_bla(Sidecar|Asar|Pyc|Init|S\b|T\b)/i.test(line)) return false;
    if (/interlockSafetyCorpus|enclave|hardware-tee-bridge/i.test(line)) return false;
    if (/^\s*void\s+[a-zA-Z_$][\w$]*\s*;?\s*$/.test(line)) return false;
    return true;
  });

  return {
    strategy: "JS-1-naive",
    code: filtered.join("\n"),
    diagnostics: {
      removedLines: lines.length - filtered.length,
      warning: "Naive stripping breaks seed-coupled decoders and leaves PRNG-renamed SCC decoys intact.",
    },
  };
}
