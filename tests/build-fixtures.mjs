import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import {
  packAsarBuffer,
  buildSafetensorsBuffer,
} from "../../bla/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, "fixtures");
const GEN_DIR = path.join(FIXTURES_DIR, "generated");

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

function encodeUleb(value) {
  const out = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return Buffer.from(out);
}

function encodeSleb(value) {
  const out = [];
  let v = value | 0;
  while (true) {
    const byte = v & 0x7f;
    v >>= 7;
    const signBit = (byte & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      out.push(byte);
      break;
    }
    out.push(byte | 0x80);
  }
  return Buffer.from(out);
}

function wasmStr(str) {
  const b = Buffer.from(str, "utf8");
  return Buffer.concat([encodeUleb(b.length), b]);
}

function wasmSection(id, payload) {
  return Buffer.concat([Buffer.from([id]), encodeUleb(payload.length), payload]);
}

function buildComputeWasm() {
  // Type section: 0: (i32, i32) -> i32 ; 1: (i32) -> i32
  const typePayload = Buffer.from([
    2,
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 1, 0x7f,
  ]);
  // Function section: [type 0, type 0, type 1]
  const funcPayload = Buffer.from([3, 0, 0, 1]);
  // Memory section: 1 memory, min=1 page
  const memPayload = Buffer.from([1, 0x00, 1]);
  // Export section: calc_tier(f0), mix_checksum(f1), internal_step(f2), mem(m0)
  const expPayload = Buffer.concat([
    Buffer.from([4]),
    wasmStr("calc_tier"), Buffer.from([0x00, 0]),
    wasmStr("mix_checksum"), Buffer.from([0x00, 1]),
    wasmStr("internal_step"), Buffer.from([0x00, 2]),
    wasmStr("mem"), Buffer.from([0x02, 0]),
  ]);

  // Body 0 (calc_tier(seats, annual)): if seats >= 50 => 3 else if (seats >= 25 && annual != 0) => 3 else if seats >= 10 => 2 else 1
  const b0Instr = Buffer.concat([
    Buffer.from([0x00]), // 0 local decls
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(50), Buffer.from([0x4e]), // seats >= 50
    Buffer.from([0x04, 0x7f]), // if i32
    Buffer.from([0x41, 0x03]), // 3
    Buffer.from([0x05]), // else
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(10), Buffer.from([0x4e]), // seats >= 10
    Buffer.from([0x04, 0x7f]), // if i32
    Buffer.from([0x41, 0x02]), // 2
    Buffer.from([0x05]), // else
    Buffer.from([0x41, 0x01]), // 1
    Buffer.from([0x0b]), // end inner if
    Buffer.from([0x20, 0x01, 0x45, 0x1b]), // (unused adjust check no-op pattern? wait let's keep exact: drop unused?)
  ]);
  // Let's make clean nested branch that actually returns exact value without stack bugs!
  const cleanB0 = Buffer.concat([
    Buffer.from([0x00]), // 0 locals
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(50), Buffer.from([0x4e]),
    Buffer.from([0x04, 0x7f]), // if (seats >= 50) -> i32
    Buffer.from([0x41, 0x03]),
    Buffer.from([0x05]), // else
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(25), Buffer.from([0x4e]),
    Buffer.from([0x20, 0x01, 0x41, 0x00, 0x47, 0x71]), // & (annual != 0)
    Buffer.from([0x04, 0x7f]),
    Buffer.from([0x41, 0x03]),
    Buffer.from([0x05]),
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(10), Buffer.from([0x4e]),
    Buffer.from([0x04, 0x7f]),
    Buffer.from([0x41, 0x02]),
    Buffer.from([0x05]),
    Buffer.from([0x41, 0x01]),
    Buffer.from([0x0b]),
    Buffer.from([0x0b]),
    Buffer.from([0x0b]),
    Buffer.from([0x0b]), // function end
  ]);

  // Body 1 (mix_checksum(a, b)): ((a * 17 + b) ^ 0x5a5a)
  const cleanB1 = Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(17), Buffer.from([0x6c]), // a * 17
    Buffer.from([0x20, 0x01, 0x6a]), // + b
    Buffer.from([0x41]), encodeSleb(0x5a5a), Buffer.from([0x73]), // ^ 0x5a5a
    Buffer.from([0x0b]),
  ]);

  // Body 2 (internal_step(x)): (x << 3) ^ (x + 19)
  const cleanB2 = Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from([0x20, 0x00, 0x41, 0x03, 0x74]), // x << 3
    Buffer.from([0x20, 0x00, 0x41]), encodeSleb(19), Buffer.from([0x6a]), // x + 19
    Buffer.from([0x73]), // xor
    Buffer.from([0x0b]),
  ]);

  void b0Instr;
  const codePayload = Buffer.concat([
    Buffer.from([3]),
    encodeUleb(cleanB0.length), cleanB0,
    encodeUleb(cleanB1.length), cleanB1,
    encodeUleb(cleanB2.length), cleanB2,
  ]);

  // Custom "name" section: subsection 0 (module name) + subsection 1 (func names)
  const modSubPayload = wasmStr("compute_engine");
  const fnMapPayload = Buffer.concat([
    encodeUleb(3),
    encodeUleb(0), wasmStr("calc_tier"),
    encodeUleb(1), wasmStr("mix_checksum"),
    encodeUleb(2), wasmStr("internal_step"),
  ]);
  const nameSectionPayload = Buffer.concat([
    wasmStr("name"),
    Buffer.from([0]), encodeUleb(modSubPayload.length), modSubPayload,
    Buffer.from([1]), encodeUleb(fnMapPayload.length), fnMapPayload,
  ]);

  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    wasmSection(1, typePayload),
    wasmSection(3, funcPayload),
    wasmSection(5, memPayload),
    wasmSection(7, expPayload),
    wasmSection(10, codePayload),
    wasmSection(0, nameSectionPayload),
  ]);
}

function buildSynthElf64EtDyn() {
  // Valid ELF64 LE ET_DYN with PT_PHDR, PT_LOAD, PT_DYNAMIC and .shstrtab, .text, .dynamic
  const ehSize = 64;
  const phEntSize = 56;
  const phNum = 3;
  const phTotal = phEntSize * phNum; // 168 -> ends at 232
  const textOff = 0x100; // 256
  const textBytes = Buffer.from([
    0xb8, 0x2a, 0x00, 0x00, 0x00, // mov eax, 42
    0xc3,                         // ret
    0x90, 0x90,
  ]);
  const dynOff = 0x110; // 272
  const dynSize = 32;   // 2 Elf64_Dyn entries: DT_NULL + DT_NULL
  const shstrOff = 0x130; // 304
  const shstrBytes = Buffer.from("\0.shstrtab\0.text\0.dynamic\0", "ascii");
  const shOff = 0x160; // 352 (8-byte aligned)
  const shNum = 4;
  const shEntSize = 64;
  const totalSize = shOff + shNum * shEntSize;

  const buf = Buffer.alloc(totalSize);
  // ELF header
  buf.write("\x7fELF", 0, "ascii");
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  buf.writeUInt16LE(3, 16); // e_type = ET_DYN
  buf.writeUInt16LE(0x3e, 18); // e_machine = EM_X86_64
  buf.writeUInt32LE(1, 20); // e_version
  buf.writeBigUInt64LE(BigInt(textOff), 24); // e_entry
  buf.writeBigUInt64LE(BigInt(ehSize), 32); // e_phoff
  buf.writeBigUInt64LE(BigInt(shOff), 40); // e_shoff
  buf.writeUInt16LE(ehSize, 52);
  buf.writeUInt16LE(phEntSize, 54);
  buf.writeUInt16LE(phNum, 56);
  buf.writeUInt16LE(shEntSize, 58);
  buf.writeUInt16LE(shNum, 60);
  buf.writeUInt16LE(1, 62); // e_shstrndx = 1

  // Phdr 0: PT_PHDR
  let p = ehSize;
  buf.writeUInt32LE(6, p); buf.writeUInt32LE(4, p + 4);
  buf.writeBigUInt64LE(BigInt(ehSize), p + 8);
  buf.writeBigUInt64LE(BigInt(ehSize), p + 16);
  buf.writeBigUInt64LE(BigInt(ehSize), p + 24);
  buf.writeBigUInt64LE(BigInt(phTotal), p + 32);
  buf.writeBigUInt64LE(BigInt(phTotal), p + 40);
  buf.writeBigUInt64LE(8n, p + 48);

  // Phdr 1: PT_LOAD covering [0..shstrOff+shstrBytes.length)
  p += phEntSize;
  const loadEnd = shstrOff + shstrBytes.length;
  buf.writeUInt32LE(1, p); buf.writeUInt32LE(5, p + 4);
  buf.writeBigUInt64LE(0n, p + 8);
  buf.writeBigUInt64LE(0n, p + 16);
  buf.writeBigUInt64LE(0n, p + 24);
  buf.writeBigUInt64LE(BigInt(loadEnd), p + 32);
  buf.writeBigUInt64LE(BigInt(loadEnd), p + 40);
  buf.writeBigUInt64LE(0x1000n, p + 48);

  // Phdr 2: PT_DYNAMIC
  p += phEntSize;
  buf.writeUInt32LE(2, p); buf.writeUInt32LE(6, p + 4);
  buf.writeBigUInt64LE(BigInt(dynOff), p + 8);
  buf.writeBigUInt64LE(BigInt(dynOff), p + 16);
  buf.writeBigUInt64LE(BigInt(dynOff), p + 24);
  buf.writeBigUInt64LE(BigInt(dynSize), p + 32);
  buf.writeBigUInt64LE(BigInt(dynSize), p + 40);
  buf.writeBigUInt64LE(8n, p + 48);

  textBytes.copy(buf, textOff);
  shstrBytes.copy(buf, shstrOff);

  const writeShdr = (idx, nameOff, type, flags, addr, off, size, align) => {
    const s = shOff + idx * shEntSize;
    buf.writeUInt32LE(nameOff, s);
    buf.writeUInt32LE(type, s + 4);
    buf.writeBigUInt64LE(BigInt(flags), s + 8);
    buf.writeBigUInt64LE(BigInt(addr), s + 16);
    buf.writeBigUInt64LE(BigInt(off), s + 24);
    buf.writeBigUInt64LE(BigInt(size), s + 32);
    buf.writeBigUInt64LE(BigInt(align), s + 48);
  };
  writeShdr(0, 0, 0, 0, 0, 0, 0, 0);
  writeShdr(1, 1, 3, 0, 0, shstrOff, shstrBytes.length, 1); // .shstrtab
  writeShdr(2, 11, 1, 6, textOff, textOff, textBytes.length, 16); // .text
  writeShdr(3, 17, 6, 3, dynOff, dynOff, dynSize, 8); // .dynamic

  return buf;
}

function buildDummyElectronFuseBinary() {
  const sentinel = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");
  const prefix = Buffer.alloc(128, 0x90);
  // Version=1, Count=6, Fuses='0','0','1','1','0','0' (ASCII '0'=0x30 disabled, '1'=0x31 enabled)
  const fusePayload = Buffer.concat([sentinel, Buffer.from([0x01, 0x06]), Buffer.from("001100", "ascii")]);
  const suffix = Buffer.alloc(128, 0xcc);
  return Buffer.concat([prefix, fusePayload, suffix]);
}

function buildSqliteFixture(outPath) {
  if (fs.existsSync(outPath)) fs.unlinkSync(outPath);
  const db = new DatabaseSync(outPath);
  db.exec(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      plan TEXT NOT NULL
    );
    CREATE TABLE licenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      seat_limit INTEGER NOT NULL,
      region TEXT NOT NULL
    );
    INSERT INTO users (email, plan) VALUES ('alice@acme.test', 'enterprise'), ('bob@acme.test', 'pro');
    INSERT INTO licenses (user_id, seat_limit, region) VALUES (1, 100, 'us-east'), (2, 25, 'eu-west');
  `);
  db.close();
}

function buildGgufFixture() {
  const alignment = 32;
  const weights = Buffer.alloc(64);
  for (let i = 0; i < 16; i += 1) weights.writeFloatLE(i * 0.25 - 1.5, i * 4);

  const encodeKv = (key, valType, valBuf) => {
    const t = Buffer.alloc(4);
    t.writeUInt32LE(valType, 0);
    return Buffer.concat([encodeGgufStrVal(key), t, valBuf]);
  };

  const hdr = Buffer.alloc(24);
  hdr.write("GGUF", 0, "ascii");
  hdr.writeUInt32LE(3, 4); // version 3
  hdr.writeBigUInt64LE(1n, 8); // 1 tensor
  hdr.writeBigUInt64LE(3n, 16); // 3 KV entries

  const kvs = Buffer.concat([
    encodeKv("general.architecture", 8, encodeGgufStrVal("llama")),
    encodeKv("general.name", 8, encodeGgufStrVal("acme-mini-v1")),
    encodeKv("llama.block_count", 4, uint32Buf(2)),
  ]);

  // Tensor info: name, n_dims(2), dim0(4), dim1(4), ggml_type(0=F32), offset(0)
  const tiHeader = Buffer.alloc(4 + 16 + 4 + 8);
  tiHeader.writeUInt32LE(2, 0);
  tiHeader.writeBigUInt64LE(4n, 4);
  tiHeader.writeBigUInt64LE(4n, 12);
  tiHeader.writeUInt32LE(0, 20);
  tiHeader.writeBigUInt64LE(0n, 24);
  const tensorInfo = Buffer.concat([encodeGgufStrVal("blk.0.attn_q.weight"), tiHeader]);

  const preData = Buffer.concat([hdr, kvs, tensorInfo]);
  const alignedStart = Math.ceil(preData.length / alignment) * alignment;
  const pad = Buffer.alloc(alignedStart - preData.length, 0);
  return Buffer.concat([preData, pad, weights]);
}

function uint32Buf(v) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0, 0);
  return b;
}

function encodeGgufStrVal(str) {
  const sb = Buffer.from(str, "utf8");
  const hdr = Buffer.alloc(8);
  hdr.writeBigUInt64LE(BigInt(sb.length), 0);
  return Buffer.concat([hdr, sb]);
}

async function main() {
  ensureDir(GEN_DIR);

  // 1. Electron ASAR + Fuse Binary
  const elDir = path.join(FIXTURES_DIR, "electron-app");
  const asarBuf = packAsarBuffer([
    { relativePath: "package.json", content: Buffer.from(JSON.stringify({ name: "acme-electron", version: "1.0.0", main: "main.cjs" }, null, 2)) },
    { relativePath: "main.cjs", content: fs.readFileSync(path.join(elDir, "main.cjs")) },
    { relativePath: "preload.cjs", content: fs.readFileSync(path.join(elDir, "preload.cjs")) },
    { relativePath: "renderer.js", content: fs.readFileSync(path.join(elDir, "renderer.js")) },
    { relativePath: "renderer.js.map", content: fs.readFileSync(path.join(elDir, "renderer.js.map")) },
  ]);
  fs.writeFileSync(path.join(GEN_DIR, "app.asar"), asarBuf);
  fs.writeFileSync(path.join(GEN_DIR, "electron-bin-dummy.bin"), buildDummyElectronFuseBinary());

  // 2. Go CLI binary + Synthetic ELF64 ET_DYN
  const goExePath = path.join(GEN_DIR, "go-cli.exe");
  execFileSync("go", ["build", "-o", goExePath, path.join(FIXTURES_DIR, "go-cli", "main.go")], {
    stdio: "inherit",
  });
  fs.writeFileSync(path.join(GEN_DIR, "synth-etdyn.so"), buildSynthElf64EtDyn());

  // 3. WASM module + validate
  const wasmBuf = buildComputeWasm();
  if (!WebAssembly.validate(wasmBuf)) {
    throw new Error("Generated compute.wasm failed WebAssembly.validate");
  }
  fs.writeFileSync(path.join(GEN_DIR, "compute.wasm"), wasmBuf);

  // 4. Python compiled .pyc (Python 3.13 native AND a 3.12-header variant for co_consts weave check)
  const pySrc = path.join(FIXTURES_DIR, "python", "engine.py");
  const pyc313Path = path.join(GEN_DIR, "engine.cpython-313.pyc");
  execFileSync("python", ["-c", `import py_compile; py_compile.compile(r'${pySrc}', cfile=r'${pyc313Path}', doraise=True)`], {
    stdio: "inherit",
  });
  // Also emit a copy tagged with CPython 3.12 magic (3531 little-endian + 0x0d0a0000 -> wait 3531 = 0xcb0d0d0a)
  // Python 3.12 magic: (3531 | (0x0a0d << 16)) -> let's build via importlib._bootstrap_external if needed or test with Python 3.12 magic bytes
  const pycRaw = fs.readFileSync(pyc313Path);
  const pyc312Compat = Buffer.from(pycRaw);
  pyc312Compat.writeUInt16LE(3531, 0);
  pyc312Compat[2] = 0x0d;
  pyc312Compat[3] = 0x0a;
  fs.writeFileSync(path.join(GEN_DIR, "engine-312magic.pyc"), pyc312Compat);

  // 5. SQLite + Safetensors + GGUF
  buildSqliteFixture(path.join(GEN_DIR, "store.sqlite"));

  const t1 = Buffer.alloc(32);
  for (let i = 0; i < 8; i += 1) t1.writeFloatLE((i + 1) * 0.5, i * 4);
  const stBuf = buildSafetensorsBuffer(
    {
      __metadata__: { format: "pt", model: "acme-embed-v1" },
      "proj.weight": { dtype: "F32", shape: [2, 4], data_offsets: [0, 32] },
    },
    t1
  );
  fs.writeFileSync(path.join(GEN_DIR, "weights.safetensors"), stBuf);
  fs.writeFileSync(path.join(GEN_DIR, "model.gguf"), buildGgufFixture());

  console.log("Built all fixtures cleanly in:", GEN_DIR);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
