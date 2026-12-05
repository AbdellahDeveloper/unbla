import type { NativeRecoveryResult } from "../../core/types.js";
import { unblaElectronFuses } from "../electron/asar-and-fuses.js";

const NATIVE_BLA_MARKERS: readonly Buffer[] = [
  Buffer.from(".dep-v0", "ascii"),
  Buffer.from("\xff Go buildinf:", "latin1"),
  Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii"),
  Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]),
  Buffer.from([0xdc, 0xdc, 0xf5, 0xf5]),
  Buffer.from("bla.sidecar", "ascii"),
  Buffer.from("/rustc/", "ascii"),
  Buffer.from("systemDiagnostics", "ascii"),
  Buffer.from(".?AVEnclaveRing0Transport", "ascii"),
  Buffer.from(".?AVHardwareLicenseLeaseValidator", "ascii"),
  Buffer.from("github.com/tee-enclave/zero-trust-shim", "ascii"),
];

const BUN_TRAILER = Buffer.from("\n---- Bun! ----\n", "latin1");
const BUN_SUFFIX_BYTES = 32 + BUN_TRAILER.length;
const ELECTRON_FUSE_SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX", "ascii");

export interface PeSectionInfo {
  readonly index: number;
  readonly headerOff: number;
  readonly name: string;
  readonly virtualSize: number;
  readonly virtualAddress: number;
  readonly sizeOfRawData: number;
  readonly pointerToRawData: number;
  readonly characteristics: number;
}

export interface ParsedPeInfo {
  readonly eLfanew: number;
  readonly coffOff: number;
  readonly isPe32Plus: boolean;
  readonly numSections: number;
  readonly sizeOfImageOff: number;
  readonly sizeOfImage: number;
  readonly sizeOfHeaders: number;
  readonly checksumOff: number;
  readonly sectionTableOff: number;
  readonly sections: PeSectionInfo[];
}

function stripDecoyBunTrailer(buf: Buffer): Buffer | null {
  const checkAt = (end: number): number | null => {
    if (end < BUN_SUFFIX_BYTES || !buf.subarray(end - BUN_TRAILER.length, end).equals(BUN_TRAILER)) return null;
    const byteCount = buf.readBigUInt64LE(end - BUN_SUFFIX_BYTES);
    const totalLen = byteCount + BigInt(BUN_SUFFIX_BYTES);
    if (totalLen > BigInt(end)) return null;
    const start = end - Number(totalLen);
    const slice = buf.subarray(start, end);
    if (
      slice.includes(Buffer.from("AKIAIOSFODNN7EXAMPLE", "ascii")) ||
      slice.includes(Buffer.from("SYNTHETIC_CANARY_CREDENTIAL", "ascii")) ||
      slice.includes(Buffer.from("remediationRabbitHole", "ascii")) ||
      slice.includes(Buffer.from("/enclave", "ascii"))
    ) {
      return start;
    }
    return null;
  };
  const cut = checkAt(buf.length) ?? (buf.length >= BUN_SUFFIX_BYTES + 8 ? checkAt(buf.length - 8) : null);
  return cut !== null ? buf.subarray(0, cut) : null;
}

function cleanFuseDecoysIfPresent(buf: Buffer, actions: string[]): Buffer {
  if (!buf.includes(ELECTRON_FUSE_SENTINEL)) return buf;
  const fuseRes = unblaElectronFuses(buf, { stripDecoySentinels: true, resetRealPolicy: null });
  if (fuseRes.decoyCount > 0) {
    actions.push(`zeroed-electron-fuse-decoys(${fuseRes.decoyCount})`);
    return fuseRes.buffer;
  }
  return buf;
}

function findEarliestMarker(
  buf: Buffer,
  startOffset: number
): { readonly earliest: number; readonly matchedMarker: string | null } {
  let earliest = -1;
  let matchedMarker: string | null = null;
  for (const marker of NATIVE_BLA_MARKERS) {
    const idx = buf.indexOf(marker, Math.max(0, startOffset));
    if (idx !== -1 && (earliest === -1 || idx < earliest)) {
      earliest = idx;
      matchedMarker = marker.toString("latin1");
    }
  }
  return { earliest, matchedMarker };
}

export function parsePeSections(buf: Buffer): ParsedPeInfo | null {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const eLfanew = buf.readUInt32LE(0x3c);
  if (eLfanew + 24 + 0x60 > buf.length) return null;
  if (buf.subarray(eLfanew, eLfanew + 4).toString("ascii") !== "PE\0\0") return null;

  const coffOff = eLfanew + 4;
  const numSections = buf.readUInt16LE(coffOff + 2);
  const optSize = buf.readUInt16LE(coffOff + 16);
  const optOff = coffOff + 20;
  const magic = buf.readUInt16LE(optOff);
  const isPe32Plus = magic === 0x20b;
  const sizeOfImageOff = optOff + 56;
  const sizeOfHeadersOff = optOff + 60;
  const checksumOff = optOff + 64;
  const sectionTableOff = optOff + optSize;

  const sections: PeSectionInfo[] = [];
  for (let i = 0; i < numSections; i += 1) {
    const off = sectionTableOff + i * 40;
    if (off + 40 > buf.length) break;
    const rawName = buf.subarray(off, off + 8).toString("ascii").replace(/\0+$/, "");
    sections.push({
      index: i,
      headerOff: off,
      name: rawName,
      virtualSize: buf.readUInt32LE(off + 8),
      virtualAddress: buf.readUInt32LE(off + 12),
      sizeOfRawData: buf.readUInt32LE(off + 16),
      pointerToRawData: buf.readUInt32LE(off + 20),
      characteristics: buf.readUInt32LE(off + 36),
    });
  }

  return {
    eLfanew,
    coffOff,
    isPe32Plus,
    numSections,
    sizeOfImageOff,
    sizeOfImage: buf.readUInt32LE(sizeOfImageOff),
    sizeOfHeaders: buf.readUInt32LE(sizeOfHeadersOff),
    checksumOff,
    sectionTableOff,
    sections,
  };
}

function alignUp(val: number, align: number): number {
  if (!align) return val;
  return Math.ceil(val / align) * align;
}

function findMachODataEnd(buf: Buffer): number | null {
  if (buf.length < 28) return null;
  const magicBE = buf.readUInt32BE(0);
  const magicLE = buf.readUInt32LE(0);

  if (magicBE === 0xcafebabe || magicBE === 0xbebafeca) {
    const nfat = magicBE === 0xcafebabe ? buf.readUInt32BE(4) : buf.readUInt32LE(4);
    if (nfat > 0 && nfat <= 30 && 8 + nfat * 20 <= buf.length) {
      let maxEnd = 8 + nfat * 20;
      for (let i = 0; i < nfat; i += 1) {
        const off = 8 + i * 20;
        const foff = magicBE === 0xcafebabe ? buf.readUInt32BE(off + 8) : buf.readUInt32LE(off + 8);
        const fsize = magicBE === 0xcafebabe ? buf.readUInt32BE(off + 12) : buf.readUInt32LE(off + 12);
        if (foff + fsize > maxEnd) maxEnd = foff + fsize;
      }
      return maxEnd;
    }
    return null;
  }

  let is64 = false;
  let le = true;
  if (magicLE === 0xfeedface) {
    is64 = false;
    le = true;
  } else if (magicLE === 0xfeedfacf) {
    is64 = true;
    le = true;
  } else if (magicBE === 0xfeedface) {
    is64 = false;
    le = false;
  } else if (magicBE === 0xfeedfacf) {
    is64 = true;
    le = false;
  } else {
    return null;
  }

  const hdrSize = is64 ? 32 : 28;
  if (buf.length < hdrSize) return null;
  const ncmds = le ? buf.readUInt32LE(16) : buf.readUInt32BE(16);
  const sizeofcmds = le ? buf.readUInt32LE(20) : buf.readUInt32BE(20);
  let cmdOff = hdrSize;
  const cmdsEnd = Math.min(buf.length, hdrSize + sizeofcmds);
  let maxEnd = cmdsEnd;

  for (let i = 0; i < ncmds && cmdOff + 8 <= cmdsEnd; i += 1) {
    const cmd = le ? buf.readUInt32LE(cmdOff) : buf.readUInt32BE(cmdOff);
    const cmdsize = le ? buf.readUInt32LE(cmdOff + 4) : buf.readUInt32BE(cmdOff + 4);
    if (cmdsize < 8 || cmdOff + cmdsize > cmdsEnd) break;
    if (cmd === 0x01 && cmdsize >= 56) {
      const foff = le ? buf.readUInt32LE(cmdOff + 32) : buf.readUInt32BE(cmdOff + 32);
      const fsize = le ? buf.readUInt32LE(cmdOff + 36) : buf.readUInt32BE(cmdOff + 36);
      if (foff + fsize > maxEnd) maxEnd = foff + fsize;
    } else if (cmd === 0x19 && cmdsize >= 64) {
      const foff = Number(le ? buf.readBigUInt64LE(cmdOff + 40) : buf.readBigUInt64BE(cmdOff + 40));
      const fsize = Number(le ? buf.readBigUInt64LE(cmdOff + 48) : buf.readBigUInt64BE(cmdOff + 48));
      if (foff + fsize > maxEnd) maxEnd = foff + fsize;
    }
    cmdOff += cmdsize;
  }
  return maxEnd;
}

/**
 * Strategy N-1: Trailer carver anchored past max mapped section/segment end.
 */
export function stripNativeEofTrailer(buffer: Buffer): Omit<NativeRecoveryResult, "format"> {
  const out = Buffer.from(buffer);
  const pe = parsePeSections(out);
  const machEnd = pe ? null : findMachODataEnd(out);
  let scanFrom = 0;
  if (pe && pe.sections.length > 0) {
    for (const s of pe.sections) {
      if (s.name !== ".enclave") {
        const end = s.pointerToRawData + s.sizeOfRawData;
        if (end > scanFrom) scanFrom = end;
      }
    }
  } else if (machEnd !== null) {
    scanFrom = machEnd;
  } else if (out.length >= 64 && out.subarray(0, 4).toString("ascii") === "\x7fELF" && out[5] === 1) {
    if (out[4] === 2) {
      const eShoff = Number(out.readBigUInt64LE(40));
      const eShentsize = out.readUInt16LE(58);
      const eShnum = out.readUInt16LE(60);
      scanFrom = Math.max(scanFrom, eShoff + eShentsize * eShnum);
    } else if (out[4] === 1) {
      const eShoff = out.readUInt32LE(32);
      const eShentsize = out.readUInt16LE(46);
      const eShnum = out.readUInt16LE(48);
      scanFrom = Math.max(scanFrom, eShoff + eShentsize * eShnum);
    }
  }

  const { earliest, matchedMarker } = findEarliestMarker(out, scanFrom);
  if (earliest !== -1 && earliest >= scanFrom) {
    let cut = earliest;
    while (cut > scanFrom && cut - earliest > -64 && out[cut - 1] === 0) {
      cut -= 1;
    }
    if (cut - scanFrom < 32 && scanFrom > 0) cut = scanFrom;
    return {
      strategy: "N-1-eof-carve",
      buffer: out.subarray(0, cut),
      stats: {
        bytesBefore: out.length,
        bytesAfter: cut,
        bytesRemoved: out.length - cut,
        matchedMarker,
      },
    };
  }

  return {
    strategy: "N-1-eof-carve",
    buffer: out,
    stats: { bytesBefore: out.length, bytesAfter: out.length, bytesRemoved: 0, matchedMarker: null },
  };
}

/**
 * Strategy N-2: Structural section/segment unlinking (PE + ELF + Mach-O + Bun).
 */
export function unblaNativeBinary(rawBuffer: Buffer): NativeRecoveryResult {
  const extraActions: string[] = [];
  const bunStripped = stripDecoyBunTrailer(rawBuffer);
  const buffer = bunStripped ?? rawBuffer;
  if (bunStripped) {
    extraActions.push(`stripped-bun-decoy-trailer(${rawBuffer.length - bunStripped.length}B)`);
  }
  const pe = parsePeSections(buffer);
  if (pe) {
    const out = Buffer.from(buffer);
    const actions = [...extraActions];
    const lastSec = pe.sections[pe.sections.length - 1];
    let targetLen = out.length;

    const isLastBlaplant =
      Boolean(lastSec) &&
      pe.sections.length >= 2 &&
      lastSec !== undefined &&
      (lastSec.name === ".enclave" ||
        ((lastSec.name === ".go.buildin" || lastSec.name === ".go.build" || lastSec.name === ".isolate") &&
          findEarliestMarker(
            out.subarray(lastSec.pointerToRawData, Math.min(out.length, lastSec.pointerToRawData + lastSec.sizeOfRawData)),
            0
          ).earliest !== -1));

    if (isLastBlaplant && lastSec) {
      const prevSecs = pe.sections.slice(0, -1);
      const prevRawEnd = Math.max(
        pe.sizeOfHeaders,
        ...prevSecs.map((s) => s.pointerToRawData + s.sizeOfRawData)
      );
      const sectionAlign = out.readUInt32LE(pe.coffOff + 20 + 32) || 0x1000;
      const prevImageEnd = Math.max(
        ...prevSecs.map((s) => alignUp(s.virtualAddress + Math.max(s.virtualSize, s.sizeOfRawData), sectionAlign))
      );

      out.writeUInt16LE(pe.numSections - 1, pe.coffOff + 2);
      out.writeUInt32LE(prevImageEnd, pe.sizeOfImageOff);
      out.writeUInt32LE(0, pe.checksumOff);
      out.fill(0x00, lastSec.headerOff, lastSec.headerOff + 40);
      targetLen = prevRawEnd;
      actions.push(`unlinked-pe-section(${lastSec.name}, rawStart=${lastSec.pointerToRawData})`);
    } else {
      const maxRawEnd = Math.max(
        pe.sizeOfHeaders,
        ...pe.sections.map((s) => s.pointerToRawData + s.sizeOfRawData)
      );
      const { earliest, matchedMarker } = findEarliestMarker(out, maxRawEnd);
      if (earliest !== -1) {
        targetLen = maxRawEnd;
        actions.push(`carved-pe-eof-overlay(marker=${matchedMarker ?? "unknown"}, rawEnd=${maxRawEnd})`);
      }
    }

    let slackCleaned = 0;
    for (const s of pe.sections) {
      if (s.name === ".enclave") continue;
      if (s.sizeOfRawData > s.virtualSize && s.pointerToRawData + s.sizeOfRawData <= targetLen) {
        const slackStart = s.pointerToRawData + s.virtualSize;
        const slackEnd = s.pointerToRawData + s.sizeOfRawData;
        const slack = out.subarray(slackStart, slackEnd);
        const { earliest } = findEarliestMarker(slack, 0);
        if (earliest !== -1) {
          out.fill(0x00, slackStart, slackEnd);
          slackCleaned += slackEnd - slackStart;
        }
      }
    }
    if (slackCleaned > 0) actions.push(`zeroed-pe-slack(${slackCleaned}B)`);

    const finalBuf = cleanFuseDecoysIfPresent(out.subarray(0, targetLen), actions);
    return {
      format: "native-pe",
      strategy: "N-2-structural",
      buffer: finalBuf,
      stats: {
        bytesBefore: rawBuffer.length,
        bytesAfter: finalBuf.length,
        bytesRemoved: rawBuffer.length - finalBuf.length,
        actions,
      },
    };
  }

  if (
    buffer.length >= 52 &&
    buffer.subarray(0, 4).toString("ascii") === "\x7fELF" &&
    (buffer[4] === 1 || buffer[4] === 2) &&
    buffer[5] === 1
  ) {
    const is64 = buffer[4] === 2;
    if (is64 && buffer.length < 64) {
      const carved = stripNativeEofTrailer(buffer);
      return { format: "native-elf64", ...carved };
    }

    const out = Buffer.from(buffer);
    const readAddr = (off: number): number => (is64 ? Number(out.readBigUInt64LE(off)) : out.readUInt32LE(off));
    const writeAddr = (buf: Buffer, val: number, off: number): number =>
      is64 ? buf.writeBigUInt64LE(BigInt(val), off) : buf.writeUInt32LE(val >>> 0, off);

    const spec = is64
      ? {
          ehSize: 64,
          ePhoffOff: 32,
          eShoffOff: 40,
          ePhentsizeOff: 54,
          ePhnumOff: 56,
          eShentsizeOff: 58,
          eShnumOff: 60,
          eShstrndxOff: 62,
          phOffOff: 8,
          phVaddrOff: 16,
          phPaddrOff: 24,
          phFileszOff: 32,
          phMemszOff: 40,
          shTypeOff: 4,
          shOffOff: 24,
          shSizeOff: 32,
          align: 8,
          fmt: "native-elf64",
        }
      : {
          ehSize: 52,
          ePhoffOff: 28,
          eShoffOff: 32,
          ePhentsizeOff: 42,
          ePhnumOff: 44,
          eShentsizeOff: 46,
          eShnumOff: 48,
          eShstrndxOff: 50,
          phOffOff: 4,
          phVaddrOff: 8,
          phPaddrOff: 12,
          phFileszOff: 16,
          phMemszOff: 20,
          shTypeOff: 4,
          shOffOff: 16,
          shSizeOff: 20,
          align: 4,
          fmt: "native-elf32",
        };

    const eType = out.readUInt16LE(16);
    const ePhoff = readAddr(spec.ePhoffOff);
    const eShoff = readAddr(spec.eShoffOff);
    const ePhentsize = out.readUInt16LE(spec.ePhentsizeOff);
    const ePhnum = out.readUInt16LE(spec.ePhnumOff);
    const eShentsize = out.readUInt16LE(spec.eShentsizeOff);
    const eShnum = out.readUInt16LE(spec.eShnumOff);
    const eShstrndx = out.readUInt16LE(spec.eShstrndxOff);
    const actions = [...extraActions];

    if ((eType === 3 || eType === 2) && eShoff > 0 && eShnum > 1 && eShstrndx < eShnum) {
      const shstrsHdrOff = eShoff + eShstrndx * eShentsize;
      const shstrOff = readAddr(shstrsHdrOff + spec.shOffOff);
      const shstrSize = readAddr(shstrsHdrOff + spec.shSizeOff);
      const shstrBuf = out.subarray(shstrOff, shstrOff + shstrSize);

      const lastShOff = eShoff + (eShnum - 1) * eShentsize;
      const lastNameIdx = out.readUInt32LE(lastShOff);
      const nul = shstrBuf.indexOf(0, lastNameIdx);
      const lastShName = shstrBuf.subarray(lastNameIdx, nul === -1 ? shstrBuf.length : nul).toString("ascii");

      const lastElfSecEnd = readAddr(lastShOff + spec.shOffOff) + readAddr(lastShOff + spec.shSizeOff);
      const isElfBlaSection =
        lastShName === ".enclave" ||
        ((lastShName === ".go.buildinfo" || lastShName === ".isolate") &&
          findEarliestMarker(out.subarray(readAddr(lastShOff + spec.shOffOff), Math.min(out.length, lastElfSecEnd)), 0).earliest !== -1);

      if (isElfBlaSection && ePhnum >= 2) {
        const enclaveOffset = readAddr(lastShOff + spec.shOffOff);
        const origPhnum = ePhnum - 1;
        const origPhTableBytes = origPhnum * ePhentsize;
        const keptPhdrs: Buffer[] = [];
        for (let i = 0; i < origPhnum; i += 1) {
          keptPhdrs.push(Buffer.from(out.subarray(ePhoff + i * ePhentsize, ePhoff + (i + 1) * ePhentsize)));
        }

        const prevSections: Array<{ idx: number; hdrOff: number; shType: number; off: number; sz: number }> = [];
        for (let i = 0; i < eShnum - 1; i += 1) {
          const s = eShoff + i * eShentsize;
          const shType = out.readUInt32LE(s + spec.shTypeOff);
          const off = readAddr(s + spec.shOffOff);
          const sz = readAddr(s + spec.shSizeOff);
          prevSections.push({ idx: i, hdrOff: s, shType, off, sz });
        }

        const origShstrBytes = Buffer.from(shstrBuf.subarray(0, lastNameIdx));
        const nonMovedEnd = Math.max(
          spec.ehSize + origPhTableBytes,
          ...prevSections.map((s) => (s.idx === eShstrndx || s.shType === 8 ? 0 : s.off + s.sz))
        );
        const shstrWasRelocatedAfterEnclave = shstrOff >= enclaveOffset || shstrOff > nonMovedEnd + 64;
        const targetShstrOff = shstrWasRelocatedAfterEnclave ? alignUp(nonMovedEnd, spec.align) : shstrOff;
        const alignedShoff = alignUp(Math.max(nonMovedEnd, targetShstrOff + origShstrBytes.length), spec.align);

        if (ePhoff !== spec.ehSize) {
          for (const ph of keptPhdrs) {
            if (ph.readUInt32LE(0) === 6) {
              writeAddr(ph, spec.ehSize, spec.phOffOff);
              writeAddr(ph, spec.ehSize, spec.phVaddrOff);
              writeAddr(ph, spec.ehSize, spec.phPaddrOff);
              writeAddr(ph, origPhTableBytes, spec.phFileszOff);
              writeAddr(ph, origPhTableBytes, spec.phMemszOff);
            }
          }
          Buffer.concat(keptPhdrs).copy(out, spec.ehSize);
          writeAddr(out, spec.ehSize, spec.ePhoffOff);
          actions.push(`restored-${spec.fmt}-e_phoff-to-${spec.ehSize}`);
        }
        out.writeUInt16LE(origPhnum, spec.ePhnumOff);

        const keptShdrBuf = Buffer.from(out.subarray(eShoff, eShoff + (eShnum - 1) * eShentsize));
        if (targetShstrOff < alignedShoff) {
          origShstrBytes.copy(out, targetShstrOff);
        }
        if (enclaveOffset > alignedShoff) {
          out.fill(0x00, targetShstrOff + origShstrBytes.length, enclaveOffset);
        }
        keptShdrBuf.copy(out, alignedShoff);

        const copiedShstrHdrOff = alignedShoff + eShstrndx * eShentsize;
        writeAddr(out, targetShstrOff, copiedShstrHdrOff + spec.shOffOff);
        writeAddr(out, origShstrBytes.length, copiedShstrHdrOff + spec.shSizeOff);

        writeAddr(out, alignedShoff, spec.eShoffOff);
        out.writeUInt16LE(eShnum - 1, spec.eShnumOff);
        if (shstrWasRelocatedAfterEnclave) {
          actions.push(`relocated-shstrtab(to=${targetShstrOff})`);
        }

        const newTotal = alignedShoff + (eShnum - 1) * eShentsize;
        actions.push(`unlinked-${spec.fmt}-${lastShName}(origEnd=${newTotal})`);
        const finalBuf = cleanFuseDecoysIfPresent(out.subarray(0, newTotal), actions);
        return {
          format: spec.fmt,
          strategy: "N-2-structural",
          buffer: finalBuf,
          stats: {
            bytesBefore: rawBuffer.length,
            bytesAfter: finalBuf.length,
            bytesRemoved: rawBuffer.length - finalBuf.length,
            actions,
          },
        };
      }
    }

    if ((eType === 3 || eType === 2) && eShnum === 0 && ePhnum >= 2 && ePhoff >= spec.ehSize) {
      const lastPhOff = ePhoff + (ePhnum - 1) * ePhentsize;
      const pType = out.readUInt32LE(lastPhOff);
      const pOffset = readAddr(lastPhOff + spec.phOffOff);
      const pFilesz = readAddr(lastPhOff + spec.phFileszOff);
      if (pType === 1 && pOffset + pFilesz <= out.length) {
        const segSlice = out.subarray(pOffset, pOffset + pFilesz);
        if (findEarliestMarker(segSlice, 0).earliest !== -1) {
          const origPhnum = ePhnum - 1;
          const origPhBytes = origPhnum * ePhentsize;
          const keptPhdrs: Buffer[] = [];
          for (let i = 0; i < origPhnum; i += 1) {
            keptPhdrs.push(Buffer.from(out.subarray(ePhoff + i * ePhentsize, ePhoff + (i + 1) * ePhentsize)));
          }
          if (ePhoff !== spec.ehSize) {
            for (const ph of keptPhdrs) {
              if (ph.readUInt32LE(0) === 6) {
                writeAddr(ph, spec.ehSize, spec.phOffOff);
                writeAddr(ph, spec.ehSize, spec.phVaddrOff);
                writeAddr(ph, spec.ehSize, spec.phPaddrOff);
                writeAddr(ph, origPhBytes, spec.phFileszOff);
                writeAddr(ph, origPhBytes, spec.phMemszOff);
              }
            }
            Buffer.concat(keptPhdrs).copy(out, spec.ehSize);
            writeAddr(out, spec.ehSize, spec.ePhoffOff);
          }
          out.writeUInt16LE(origPhnum, spec.ePhnumOff);
          actions.push(`unlinked-sectionless-${spec.fmt}-ptload(origEnd=${pOffset})`);
          const finalBuf = cleanFuseDecoysIfPresent(out.subarray(0, pOffset), actions);
          return {
            format: spec.fmt,
            strategy: "N-2-structural",
            buffer: finalBuf,
            stats: {
              bytesBefore: rawBuffer.length,
              bytesAfter: finalBuf.length,
              bytesRemoved: rawBuffer.length - finalBuf.length,
              actions,
            },
          };
        }
      }
    }

    const carved = stripNativeEofTrailer(out);
    const finalBuf = cleanFuseDecoysIfPresent(carved.buffer, actions);
    return {
      format: spec.fmt,
      strategy: carved.strategy,
      buffer: finalBuf,
      stats: { ...carved.stats, bytesBefore: rawBuffer.length, bytesAfter: finalBuf.length, actions },
    };
  }

  if (findMachODataEnd(buffer) !== null) {
    const carved = stripNativeEofTrailer(buffer);
    const finalBuf = cleanFuseDecoysIfPresent(carved.buffer, extraActions);
    return { format: "native-macho", ...carved, buffer: finalBuf };
  }

  const fallback = stripNativeEofTrailer(buffer);
  const finalBuf = cleanFuseDecoysIfPresent(fallback.buffer, extraActions);
  return { format: "native-other", ...fallback, buffer: finalBuf };
}
