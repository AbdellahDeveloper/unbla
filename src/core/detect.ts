import path from "node:path";
import type { UnblaFormat } from "./types.js";

/**
 * Detect artifact format from extension and binary magic bytes across all supported `bla` targets.
 */
export function detectUnblaFormat(filePath: string, buf: Buffer): UnblaFormat {
  const ext = path.extname(filePath).toLowerCase();

  if (/\.d\.[cm]?ts$/i.test(filePath)) return "ts-decl";
  if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"].includes(ext)) return "js";
  if (ext === ".html" || ext === ".htm") return "html-bundle";
  if (ext === ".map") return "sourcemap";
  if (ext === ".py") return "python";
  if (ext === ".pyc") return "pyc";

  if (
    ext === ".asar" ||
    (buf.length >= 16 &&
      buf.readUInt32LE(0) === 4 &&
      buf.subarray(16).toString("utf8").trimStart().startsWith('{"files"'))
  ) {
    return "asar";
  }

  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x6d736100) return "wasm";
  if (buf.length >= 16 && buf.subarray(0, 16).toString("ascii").startsWith("SQLite format 3")) return "sqlite";
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x46554747) return "gguf";
  if (
    ext === ".safetensors" ||
    (buf.length >= 10 &&
      buf[8] === 0x7b &&
      buf[9] === 0x22 &&
      buf.readUInt32LE(4) === 0 &&
      buf.readUInt32LE(0) > 2 &&
      buf.readUInt32LE(0) < 100_000_000)
  ) {
    return "safetensors";
  }

  if (buf.length >= 0x70 && buf.subarray(0, 4).toString("latin1") === "dex\n") return "android-dex";
  if (buf.length >= 4 && buf.readUInt32LE(0) === 0xfab11baf) return "il2cpp-metadata";
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("latin1") === "FOR1" &&
    buf.subarray(8, 12).toString("latin1") === "BEAM"
  ) {
    return "erlang-beam";
  }
  if (buf.length >= 512 && buf.readUInt32LE(0) === 0x0a324655 && buf.readUInt32LE(4) === 0x9e5d5157) {
    return "firmware-uf2";
  }
  if (buf.length >= 24) {
    const pcapLe = buf.readUInt32LE(0);
    const pcapBe = buf.readUInt32BE(0);
    if (
      pcapLe === 0xa1b2c3d4 ||
      pcapLe === 0xa1b23c4d ||
      pcapBe === 0xa1b2c3d4 ||
      pcapBe === 0xa1b23c4d ||
      pcapLe === 0x0a0d0d0a
    ) {
      return "pcap-capture";
    }
  }

  if (
    buf.length >= 8 &&
    (buf.subarray(0, 8).toString("ascii") === "bplist00" || buf.subarray(0, 8).toString("ascii") === "bplist01")
  ) {
    return "apple-plist";
  }
  if (
    ext === ".plist" ||
    ext === ".entitlements" ||
    ext === ".mobileprovision" ||
    (buf.length >= 16 && /<plist\b/i.test(buf.subarray(0, Math.min(512, buf.length)).toString("utf8")))
  ) {
    return "apple-plist";
  }

  if (buf.length >= 4 && buf.readUInt32BE(0) === 0xcafebabe) {
    if (ext === ".class") return "jvm-class";
    if (buf.length >= 8) {
      const nfat = buf.readUInt32BE(4);
      const maj = buf.readUInt16BE(6);
      if (nfat > 30 && maj >= 45 && maj <= 90) return "jvm-class";
    }
    return "native"; // fat Mach-O
  }

  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    if (buf.includes(Buffer.from("BSJB", "ascii"))) {
      return "dotnet-managed";
    }
    return "native";
  }

  if (buf.length >= 4) {
    const mBe = buf.readUInt32BE(0);
    if (
      buf.subarray(0, 4).toString("ascii") === "\x7fELF" ||
      mBe === 0xfeedface ||
      mBe === 0xcefaedfe ||
      mBe === 0xfeedfacf ||
      mBe === 0xcffaedfe ||
      mBe === 0xbebafeca
    ) {
      return "native";
    }
  }

  if (buf.length >= 4 && buf.readUInt32LE(0) === 0x04034b50) {
    return ext === ".apk" ? "android-apk" : "archive-zip";
  }

  if (
    ext === ".ptx" ||
    (/\.version\s+\d/.test(buf.subarray(0, Math.min(512, buf.length)).toString("utf8")) &&
      /\.(?:entry|target)\s+/.test(buf.toString("utf8")))
  ) {
    return "gpu-ptx";
  }

  if (
    ext === ".evm" ||
    ext === ".bin-evm" ||
    ext === ".solidity-bin" ||
    buf.includes(Buffer.from("[BLA-EVM-SHIELD]", "utf8"))
  ) {
    return "evm-bytecode";
  }

  if (buf.includes(Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii"))) {
    return "fuses";
  }

  return "unknown";
}
