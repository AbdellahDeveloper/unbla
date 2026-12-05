import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.join(__dirname, "fixtures");
const EXT_GEN = path.join(FIXTURES_DIR, "generated-ext");

function ensureDir(d) {
  fs.mkdirSync(d, { recursive: true });
}

function adler32(buf) {
  let a = 1, b = 0;
  for (let i = 0; i < buf.length; i += 1) {
    a = (a + buf[i]) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildMinimalDex() {
  // Valid dex 035 LE container: 112-byte header + 4-byte aligned map_list (2 items: header + map_list)
  const mapOff = 0x70;
  const mapList = Buffer.alloc(4 + 2 * 12, 0);
  mapList.writeUInt32LE(2, 0);
  mapList.writeUInt16LE(0x0000, 4); mapList.writeUInt32LE(1, 8); mapList.writeUInt32LE(0, 12);
  mapList.writeUInt16LE(0x1000, 16); mapList.writeUInt32LE(1, 20); mapList.writeUInt32LE(mapOff, 24);

  const buf = Buffer.alloc(mapOff + mapList.length, 0);
  buf.write("dex\n035\0", 0, "latin1");
  buf.writeUInt32LE(buf.length, 32); // file_size
  buf.writeUInt32LE(0x70, 36); // header_size
  buf.writeUInt32LE(0x12345678, 40); // endian_tag
  buf.writeUInt32LE(mapOff, 52); // map_off
  buf.writeUInt32LE(mapList.length, 104); // data_size
  buf.writeUInt32LE(mapOff, 108); // data_off
  mapList.copy(buf, mapOff);

  const sha1 = crypto.createHash("sha1").update(buf.subarray(32)).digest();
  sha1.copy(buf, 12);
  buf.writeUInt32LE(adler32(buf.subarray(12)), 8);
  return buf;
}

function buildMinimalIl2cpp() {
  const buf = Buffer.alloc(280, 0);
  buf.writeUInt32LE(0xfab11baf, 0);
  buf.writeUInt32LE(29, 4); // version
  buf.write("acme_il2cpp_test_strings", 128, "utf8");
  return buf;
}

function writeSimpleZip(files) {
  const locals = [], centrals = [];
  let off = 0;
  for (const f of files) {
    const nb = Buffer.from(f.name, "utf8");
    const comp = f.data.length > 32 ? deflateRawSync(f.data) : f.data;
    const m = f.data.length > 32 ? 8 : 0;
    const crc = crc32(f.data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(m, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(f.data.length, 22);
    lh.writeUInt16LE(nb.length, 26);
    locals.push(lh, nb, comp);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(m, 10); ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(f.data.length, 24);
    ch.writeUInt16LE(nb.length, 28); ch.writeUInt32LE(off, 42);
    centrals.push(ch, nb);
    off += 30 + nb.length + comp.length;
  }
  const cdSz = centrals.reduce((a, b) => a + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10); eocd.writeUInt32LE(cdSz, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}

function buildMinimalBinaryPlist() {
  // Objects: 0: dict(2) {1:2, 3:4}; 1: "CFBundleIdentifier"; 2: "com.acme.app"; 3: "CFBundleVersion"; 4: int 42
  const str = (s) => {
    const b = Buffer.from(s, "ascii");
    if (b.length < 15) return Buffer.concat([Buffer.from([0x50 | b.length]), b]);
    return Buffer.concat([Buffer.from([0x5f, 0x10, b.length]), b]);
  };
  const objs = [
    Buffer.from([0xd2, 1, 3, 2, 4]),
    str("CFBundleIdentifier"),
    str("com.acme.app"),
    str("CFBundleVersion"),
    Buffer.from([0x10, 42]),
  ];
  let cur = 8;
  const offs = objs.map((o) => { const p = cur; cur += o.length; return p; });
  const tbl = Buffer.from(offs); // all < 256 -> width 1
  const tr = Buffer.alloc(32, 0);
  tr[6] = 1; tr[7] = 1;
  tr.writeBigUInt64BE(BigInt(objs.length), 8);
  tr.writeBigUInt64BE(0n, 16);
  tr.writeBigUInt64BE(BigInt(cur), 24);
  return Buffer.concat([Buffer.from("bplist00", "ascii"), ...objs, tbl, tr]);
}

function buildMinimalDotnetPe() {
  // PE32 (0x10b) with 1 section `.text` at fileOff=0x200 / RVA=0x1000 containing IMAGE_COR20_HEADER + BSJB root
  const peOff = 0x80;
  const optSize = 224; // 96 std/win + 16*8 data dirs
  const secOff = peOff + 24 + optSize;
  const rawOff = 0x200;
  const totalSize = 0x400;
  const buf = Buffer.alloc(totalSize, 0);

  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOff, 0x3c);
  buf.write("PE\0\0", peOff, "ascii");
  buf.writeUInt16LE(0x014c, peOff + 4); // x86
  buf.writeUInt16LE(1, peOff + 6); // 1 section
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x0102, peOff + 22);

  const opt = peOff + 24;
  buf.writeUInt16LE(0x10b, opt); // PE32
  buf.writeUInt32LE(0x2000, opt + 56); // SizeOfImage
  buf.writeUInt32LE(0x200, opt + 60); // SizeOfHeaders
  buf.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
  // DataDirectory[14] (COM Descriptor / CLR) at opt + 96 + 14*8
  buf.writeUInt32LE(0x1000, opt + 96 + 14 * 8);
  buf.writeUInt32LE(72, opt + 96 + 14 * 8 + 4);

  // Section `.text`
  buf.write(".text\0\0\0", secOff, "ascii");
  buf.writeUInt32LE(0x200, secOff + 8); // VirtualSize
  buf.writeUInt32LE(0x1000, secOff + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, secOff + 16); // SizeOfRawData
  buf.writeUInt32LE(rawOff, secOff + 20); // PointerToRawData
  buf.writeUInt32LE(0x60000020, secOff + 36);

  // COR20 header at rawOff (0x200) -> cb=72, metadata RVA=0x1080, size=32
  buf.writeUInt32LE(72, rawOff);
  buf.writeUInt32LE(0x1080, rawOff + 8);
  buf.writeUInt32LE(32, rawOff + 12);
  // CLR metadata `BSJB` at rawOff + 0x80
  buf.write("BSJB", rawOff + 0x80, "ascii");
  return buf;
}

function buildMinimalElf32EtDyn() {
  const ehSize = 52;
  const phSize = 32;
  const phNum = 3;
  const phTotal = phSize * phNum; // 96 -> ends 148
  const textOff = 0x100;
  const textBytes = Buffer.from([0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90]);
  const dynOff = 0x110;
  const dynSize = 16;
  const shstrOff = 0x120;
  const shstrBytes = Buffer.from("\0.shstrtab\0.text\0.dynamic\0", "ascii");
  const shOff = 0x140;
  const shNum = 4;
  const shSize = 40;
  const buf = Buffer.alloc(shOff + shNum * shSize, 0);

  buf.write("\x7fELF", 0, "ascii");
  buf[4] = 1; buf[5] = 1; buf[6] = 1;
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(3, 18); // EM_386
  buf.writeUInt32LE(1, 20);
  buf.writeUInt32LE(textOff, 24);
  buf.writeUInt32LE(ehSize, 28);
  buf.writeUInt32LE(shOff, 32);
  buf.writeUInt16LE(ehSize, 40);
  buf.writeUInt16LE(phSize, 42); buf.writeUInt16LE(phNum, 44);
  buf.writeUInt16LE(shSize, 46); buf.writeUInt16LE(shNum, 48);
  buf.writeUInt16LE(1, 50);

  const wPh = (i, tp, fl, off, va, fsz, al) => {
    const p = ehSize + i * phSize;
    buf.writeUInt32LE(tp, p); buf.writeUInt32LE(off, p + 4); buf.writeUInt32LE(va, p + 8);
    buf.writeUInt32LE(va, p + 12); buf.writeUInt32LE(fsz, p + 16); buf.writeUInt32LE(fsz, p + 20);
    buf.writeUInt32LE(fl, p + 24); buf.writeUInt32LE(al, p + 28);
  };
  wPh(0, 6, 4, ehSize, ehSize, phTotal, 4);
  wPh(1, 1, 5, 0, 0, shstrOff + shstrBytes.length, 0x1000);
  wPh(2, 2, 6, dynOff, dynOff, dynSize, 4);

  textBytes.copy(buf, textOff);
  shstrBytes.copy(buf, shstrOff);

  const wSh = (i, nm, tp, fl, ad, off, sz, al) => {
    const s = shOff + i * shSize;
    buf.writeUInt32LE(nm, s); buf.writeUInt32LE(tp, s + 4); buf.writeUInt32LE(fl, s + 8);
    buf.writeUInt32LE(ad, s + 12); buf.writeUInt32LE(off, s + 16); buf.writeUInt32LE(sz, s + 20);
    buf.writeUInt32LE(al, s + 32);
  };
  wSh(0, 0, 0, 0, 0, 0, 0, 0);
  wSh(1, 1, 3, 0, 0, shstrOff, shstrBytes.length, 1);
  wSh(2, 11, 1, 6, textOff, textOff, textBytes.length, 16);
  wSh(3, 17, 6, 3, dynOff, dynOff, dynSize, 4);
  return buf;
}

function buildMinimalMachO64() {
  // Unsigned 64-bit LE Mach-O (0xfeedfacf): 32B header + 72B LC_SEGMENT_64(__TEXT) + 152B code
  const buf = Buffer.alloc(256, 0);
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4); // ARM64
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(72, 20); // sizeofcmds
  const lc = 32;
  buf.writeUInt32LE(0x19, lc); // LC_SEGMENT_64
  buf.writeUInt32LE(72, lc + 4);
  buf.write("__TEXT\0\0\0\0\0\0\0\0\0\0", lc + 8, "ascii");
  buf.writeBigUInt64LE(0x100000000n, lc + 24);
  buf.writeBigUInt64LE(0x1000n, lc + 32);
  buf.writeBigUInt64LE(0n, lc + 40); // fileoff
  buf.writeBigUInt64LE(256n, lc + 48); // filesize
  buf.writeUInt32LE(5, lc + 56); buf.writeUInt32LE(5, lc + 60);
  return buf;
}

function buildMinimalJvmClass() {
  const clsName = Buffer.from("Sample", "utf8");
  const hdr = Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34, 0x00, 0x03]); // v52, cpCount=3
  const cp1 = Buffer.from([0x07, 0x00, 0x02]); // Class #2
  const cp2 = Buffer.concat([Buffer.from([0x01]), Buffer.from([(clsName.length >> 8) & 0xff, clsName.length & 0xff]), clsName]);
  const tail = Buffer.from([
    0x00, 0x21, // access_flags = PUBLIC | SUPER
    0x00, 0x01, // this_class = #1
    0x00, 0x00, // super_class = 0
    0x00, 0x00, // interfaces_count = 0
    0x00, 0x00, // fields_count = 0
    0x00, 0x00, // methods_count = 0
    0x00, 0x00, // attributes_count = 0
  ]);
  return Buffer.concat([hdr, cp1, cp2, tail]);
}

function buildMinimalBeam() {
  const encodeChunk = (name, payload) => {
    const hdr = Buffer.alloc(8);
    hdr.write(name, 0, "latin1");
    hdr.writeUInt32BE(payload.length, 4);
    const pad = (4 - (payload.length % 4)) % 4;
    return Buffer.concat([hdr, payload, Buffer.alloc(pad, 0)]);
  };
  // AtU8 compact negative count = -2: atoms "sample", "hello"
  const atPayload = Buffer.alloc(4);
  atPayload.writeInt32BE(-2, 0);
  const a1 = Buffer.from([6 << 4, ...Buffer.from("sample", "utf8")]);
  const a2 = Buffer.from([5 << 4, ...Buffer.from("hello", "utf8")]);
  const atu8 = encodeChunk("AtU8", Buffer.concat([atPayload, a1, a2]));
  const code = encodeChunk("Code", Buffer.from([0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
  const body = Buffer.concat([Buffer.from("BEAM", "latin1"), atu8, code]);
  const hdr = Buffer.alloc(8);
  hdr.write("FOR1", 0, "latin1");
  hdr.writeUInt32BE(body.length, 4);
  return Buffer.concat([hdr, body]);
}

function buildMinimalPcap() {
  const globalHdr = Buffer.alloc(24);
  globalHdr.writeUInt32LE(0xa1b2c3d4, 0);
  globalHdr.writeUInt16LE(2, 4); globalHdr.writeUInt16LE(4, 6);
  globalHdr.writeUInt32LE(65535, 16); globalHdr.writeUInt32LE(1, 20);
  // Minimal Ethernet/UDP payload frame (50 bytes)
  const frame = Buffer.alloc(50, 0x41);
  frame[12] = 0x08; frame[13] = 0x00;
  frame[14] = 0x45; frame[23] = 17;
  const rec = Buffer.alloc(16);
  rec.writeUInt32LE(1690000000, 0);
  rec.writeUInt32LE(123, 4);
  rec.writeUInt32LE(frame.length, 8);
  rec.writeUInt32LE(frame.length, 12);
  return Buffer.concat([globalHdr, rec, frame]);
}

function buildMinimalUf2() {
  const blocks = [0, 1].map((idx) => {
    const blk = Buffer.alloc(512, 0);
    blk.writeUInt32LE(0x0a324655, 0);
    blk.writeUInt32LE(0x9e5d5157, 4);
    blk.writeUInt32LE(0x00002000, 8); // familyID present, main flash
    blk.writeUInt32LE(0x10000000 + idx * 256, 12);
    blk.writeUInt32LE(256, 16);
    blk.writeUInt32LE(idx, 20);
    blk.writeUInt32LE(2, 24);
    blk.writeUInt32LE(0xe48bff56, 28);
    blk.fill(idx === 0 ? 0xaa : 0xbb, 32, 288);
    blk.writeUInt32LE(0x0ab16f30, 508);
    return blk;
  });
  return Buffer.concat(blocks);
}

function main() {
  ensureDir(EXT_GEN);

  // Project dir fixture (HTML + bind-scope JS + WASM glue + .wasm + asset + bunfs marker)
  const projDir = path.join(FIXTURES_DIR, "project-dir");
  ensureDir(projDir);
  fs.writeFileSync(
    path.join(projDir, "panel.html"),
    `<!doctype html>
<html>
<head><title>Acme Panel</title></head>
<body>
<script type="module">
export function __vaultPanelDerive_licenseCheck(seat) {
  return (seat * 13 + 7) & 255;
}
window.__panelOut = __vaultPanelDerive_licenseCheck(9);
</script>
</body>
</html>
`,
    "utf8"
  );
  fs.writeFileSync(
    path.join(projDir, "license.cjs"),
    `"use strict";
function checkSeat(seats) {
  return seats >= 10 ? "pro" : "free";
}
module.exports = { checkSeat };
`,
    "utf8"
  );
  // WASM companion JS glue preserving returned API shape across BLA PRNG local renames
  fs.writeFileSync(
    path.join(projDir, "wasm-glue.mjs"),
    `export function wrapWasmModule(exportsObj) {
  const { ops_9833_frame_router_dispatch_kyj: stepFn } = exportsObj;
  return {
    internal_step: stepFn,
    tier: exportsObj.calc_tier,
  };
}
`,
    "utf8"
  );
  fs.writeFileSync(path.join(projDir, "readme.txt"), "acme release assets v1\n", "utf8");

  // Android DEX, IL2CPP, unsigned APK
  const dex = buildMinimalDex();
  const il2cpp = buildMinimalIl2cpp();
  fs.writeFileSync(path.join(EXT_GEN, "classes.dex"), dex);
  fs.writeFileSync(path.join(EXT_GEN, "global-metadata.dat"), il2cpp);
  fs.writeFileSync(
    path.join(EXT_GEN, "app.apk"),
    writeSimpleZip([
      { name: "AndroidManifest.xml", data: Buffer.from("<manifest package=\"com.acme.app\"/>\n", "utf8") },
      { name: "classes.dex", data: dex },
      { name: "res/global-metadata.dat", data: il2cpp },
    ])
  );

  // Apple XML + Binary Plists
  fs.writeFileSync(
    path.join(EXT_GEN, "Info.xml.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.acme.app</string>
  <key>CFBundleVersion</key>
  <integer>42</integer>
</dict>
</plist>
`,
    "utf8"
  );
  fs.writeFileSync(path.join(EXT_GEN, "Info.bplist"), buildMinimalBinaryPlist());

  // .NET CLR, ELF32, Mach-O
  fs.writeFileSync(path.join(EXT_GEN, "app-clr.exe"), buildMinimalDotnetPe());
  fs.writeFileSync(path.join(EXT_GEN, "synth-elf32.so"), buildMinimalElf32EtDyn());
  fs.writeFileSync(path.join(EXT_GEN, "synth-macho"), buildMinimalMachO64());

  // JVM .class, BEAM, EVM, PCAP, PTX, UF2
  fs.writeFileSync(path.join(EXT_GEN, "Sample.class"), buildMinimalJvmClass());
  fs.writeFileSync(path.join(EXT_GEN, "sample.beam"), buildMinimalBeam());
  fs.writeFileSync(path.join(EXT_GEN, "contract.evm"), Buffer.from([0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]));
  fs.writeFileSync(path.join(EXT_GEN, "capture.pcap"), buildMinimalPcap());
  fs.writeFileSync(
    path.join(EXT_GEN, "kernel.ptx"),
    `.version 7.5\n.target sm_80\n.visible .entry dot_step(.param .u64 p)\n{\n  ret;\n}\n`,
    "utf8"
  );
  fs.writeFileSync(path.join(EXT_GEN, "firmware.uf2"), buildMinimalUf2());

  console.log("Built extended multi-format fixtures cleanly in:", EXT_GEN);
}

main();
