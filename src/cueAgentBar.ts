// Cue direct-chat role bar visibility.
//
// Mobile collapsed (the default) shows at most 9 roles: three columns
// x three rows, sliced at render time. If the selected role sits beyond
// the first 9 it is swapped into the last visible slot, so the active
// role is never hidden while collapsed; the first eight keep their
// order and the displaced ninth role appears on expand.
//
// Desktop differs deliberately: columns adapt to width, so a strict
// 9-role slice would waste the wider bar. Desktop collapsed renders
// every role in an approximately three-row, height-capped, internally
// scrolled area (scrolled to the selected role), and "More" raises the
// cap. A narrow desktop window (<=640px) also gets three columns but
// keeps that capped-scroll behaviour instead of the strict mobile 9.
// The always-visible ops row below (More/Collapse, Sync Agents,
// + Role) sits outside the scroll area on both.
//
// Pure and unit-tested (tests/cue-agent-layout.test.mjs);
// scripts/check-cue-agent-layout.mjs executes these cases in the build.
export const CUE_AGENT_COLLAPSED_LIMIT = 9;

export function visibleCueAgents<T extends { agentUid: string }>(
  agents: readonly T[],
  activeAgentUid: string,
  expanded: boolean,
  strictLimit: boolean
): T[] {
  if (!strictLimit || expanded || agents.length <= CUE_AGENT_COLLAPSED_LIMIT) {
    return [...agents];
  }
  const visible = agents.slice(0, CUE_AGENT_COLLAPSED_LIMIT);
  const activeIndex = agents.findIndex((a) => a.agentUid === activeAgentUid);
  if (activeIndex >= CUE_AGENT_COLLAPSED_LIMIT) {
    visible[CUE_AGENT_COLLAPSED_LIMIT - 1] = agents[activeIndex];
  }
  return visible;
}
