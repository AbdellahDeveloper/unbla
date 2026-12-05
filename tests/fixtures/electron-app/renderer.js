//# sourceMappingURL=renderer.js.map
export function formatStatusBadge(name, active) {
  const mode = active ? "enabled" : "paused";
  return `[badge:${name}:${mode}]`;
}
