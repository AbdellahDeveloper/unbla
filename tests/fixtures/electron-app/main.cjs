"use strict";

const { computeLocalChecksum } = require("./preload.cjs");

function handleAppReady(channelName, payload) {
  const checksum = computeLocalChecksum(String(payload || ""));
  return {
    channel: channelName,
    status: "ready",
    checksum,
  };
}

module.exports = { handleAppReady };
