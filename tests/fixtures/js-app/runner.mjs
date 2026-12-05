import { createRequire } from "node:module";
import assert from "node:assert/strict";
import { verifySeatToken, computeBillingTier } from "./license-core.mjs";

const require = createRequire(import.meta.url);
const { computeVolumeDiscount, estimateAnnualQuota } = require("./pricing.cjs");

const seat = verifySeatToken("seat-ab12-900", "  AcmeCorp ", 30, 3);
assert.equal(seat.engine, "acme-license-engine/v2.4");
assert.equal(seat.endpoint, "https://billing.acme.internal/v2/entitlements");
assert.equal(seat.tenant, "acmecorp");
assert.equal(seat.validFormat, true);
assert.equal(seat.tier, "enterprise");
assert.equal(seat.helperName, "normalizeTenantCode");
assert.equal(computeBillingTier(0, false), "free");
assert.equal(computeBillingTier(12, false), "pro");

const quote = computeVolumeDiscount(25, 400);
assert.equal(quote.discountRate, 20);
assert.equal(quote.netCents, 8000);
assert.equal(quote.label, "seats:25:rate:20%");
assert.equal(estimateAnnualQuota(10, 2), 30000);

console.log(JSON.stringify({ ok: true, seat, quote, quota: estimateAnnualQuota(10, 2) }));
