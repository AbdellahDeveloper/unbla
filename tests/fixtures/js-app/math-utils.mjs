/**
 * Low-level arithmetic helpers used by license-core.
 */

export function rotl32(value, shift) {
  const s = shift & 31;
  return ((value << s) | (value >>> (32 - s))) >>> 0;
}

export function foldCheckBits(seed, salt) {
  // Original comment: fold seed and salt into bounded checksum
  const mixed = (seed ^ salt) + ((seed & 0xff) << 3);
  return (rotl32(mixed >>> 0, 5) & 0xffff) >>> 0;
}
