"use strict";

function computeLocalChecksum(input) {
  let acc = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    acc ^= input.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193) >>> 0;
  }
  return acc.toString(16).padStart(8, "0");
}

module.exports = { computeLocalChecksum };
