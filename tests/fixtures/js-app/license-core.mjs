import { foldCheckBits, rotl32 } from "./math-utils.mjs";

const ENGINE_BANNER = "acme-license-engine/v2.4";
const REGION_ENDPOINT = "https://billing.acme.internal/v2/entitlements";
const SEAT_PATTERN = /^seat-[a-z0-9]{4}-\d{2,4}$/i;

// Non-exported helper whose .name property tests Object.defineProperty restoration
function normalizeTenantCode(rawTenant) {
  return String(rawTenant || "default")
    .trim()
    .toLowerCase();
}

function scoreEntitlementBits(seatCount, flags) {
  const base = (seatCount * 17 + flags) | 0;
  return (base ^ (flags << 4)) & 0x7fff;
}

export function computeBillingTier(seatCount, annualBilling) {
  if (seatCount <= 0) {
    return "free";
  }
  if (seatCount >= 50 || (annualBilling && seatCount >= 25)) {
    return "enterprise";
  }
  return seatCount >= 10 ? "pro" : "starter";
}

export function verifySeatToken(seatId, tenant, seatCount, flags) {
  const normalized = normalizeTenantCode(tenant);
  const validFormat = SEAT_PATTERN.test(seatId);
  const score = scoreEntitlementBits(seatCount, flags);
  const checksum = foldCheckBits(score, normalized.length + seatCount);
  const rotated = rotl32(checksum ^ 0x5a5a, 3);
  return {
    engine: ENGINE_BANNER,
    endpoint: REGION_ENDPOINT,
    tenant: normalized,
    validFormat,
    tier: computeBillingTier(seatCount, (flags & 1) === 1),
    checksum,
    rotated,
    summary: `tenant=${normalized};tier=${computeBillingTier(seatCount, false)};score=${score}`,
    helperName: normalizeTenantCode.name,
  };
}
