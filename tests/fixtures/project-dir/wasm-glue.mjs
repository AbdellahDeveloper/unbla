export function wrapWasmModule(exportsObj) {
  const { ops_9833_frame_router_dispatch_kyj: stepFn } = exportsObj;
  return {
    internal_step: stepFn,
    tier: exportsObj.calc_tier,
  };
}
