const order = ["critical", "high", "medium", "low", "info", "unknown"];
export function severityRank(s: string) {
  const i = order.indexOf(s.toLowerCase());
  return i === -1 ? order.length : i;
}
