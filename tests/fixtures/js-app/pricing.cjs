"use strict";

function computeVolumeDiscount(seats, unitPriceCents) {
  const gross = seats * unitPriceCents;
  const discountRate = seats >= 25 ? 20 : seats >= 10 ? 10 : 0;
  const net = gross - Math.floor((gross * discountRate) / 100);
  return {
    seats,
    discountRate,
    netCents: net,
    label: `seats:${seats}:rate:${discountRate}%`,
  };
}

function estimateAnnualQuota(seats, multiplier) {
  const factor = (multiplier & 7) + 1;
  return seats * factor * 1000;
}

module.exports = {
  computeVolumeDiscount,
  estimateAnnualQuota,
};
