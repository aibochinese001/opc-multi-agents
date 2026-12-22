import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CUE_AGENT_COLLAPSED_LIMIT,
  visibleCueAgents,
} from "../src/cueAgentBar.ts";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const mainSource = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const cssSource = readFileSync(join(repoRoot, "src/styles.css"), "utf8");

const agents = (n) =>
  Array.from({ length: n }, (_, i) => ({ agentUid: `a${i + 1}` }));
const uids = (list) => list.map((a) => a.agentUid);

// Spec: mobile defaults to 3 columns x 3 rows = 9 roles, then an
// always-visible ops row (More / Sync Agents / + Role). More expands to
// all roles in a height-capped internally-scrolled area and becomes
// Collapse; at most 9 roles More is disabled, not hidden. A selected
// role beyond the first 9 must still be visible while collapsed.
// Desktop differs: auto-fill adaptive columns, collapsed renders all
// roles in a ~3-row capped scroll area (no strict 9, even <=640px).
test("collapsed limit is 9 roles", () => {
  assert.equal(CUE_AGENT_COLLAPSED_LIMIT, 9);
});

test("at most 9 roles: all shown collapsed, order untouched", () => {
  assert.deepEqual(uids(visibleCueAgents(agents(0), "", false, true)), []);
  assert.deepEqual(uids(visibleCueAgents(agents(9), "a9", false, true)), uids(agents(9)));
});

test("more than 9 roles: collapsed shows the first 9", () => {
  assert.deepEqual(
    uids(visibleCueAgents(agents(14), "a3", false, true)),
    uids(agents(9))
  );
});

test("selected role beyond the first 9 is swapped into the last slot", () => {
  const visible = uids(visibleCueAgents(agents(14), "a12", false, true));
  assert.equal(visible.length, 9);
  assert.ok(visible.includes("a12"), "active role must be visible collapsed");
  assert.deepEqual(visible.slice(0, 8), uids(agents(8)), "first eight keep order");
  assert.equal(visible[8], "a12");
});

test("expanded shows every role in original order", () => {
  assert.deepEqual(
    uids(visibleCueAgents(agents(14), "a12", true, true)),
    uids(agents(14))
  );
});

test("desktop collapsed is non-strict: all roles for capped scrolling", () => {
  assert.deepEqual(
    uids(visibleCueAgents(agents(14), "a12", false, false)),
    uids(agents(14))
  );
});

test("ops row below chips holds More, Sync Agents, + Role in order", () => {
  const barStart = mainSource.indexOf("const cueAgentBarHtml");
  const bar = mainSource.slice(
    barStart,
    mainSource.indexOf("return renderDirectChatShell", barStart)
  );
  const order = [
    "cue-agent-bar-head",
    'class="cue-agent-pills"',
    "data-select-cue-agent",
    "cue-agent-ops-row",
    "cue-toggle-agents-btn",
    "cue-sync-agents-btn",
    "cue-toggle-role-form-btn",
  ].map((needle) => bar.indexOf(needle));
  assert.ok(order.every((idx) => idx >= 0), `missing element: ${order}`);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.match(bar, /<\/div>\s*<div class="cue-agent-ops-row">/);
  assert.ok(bar.includes('tHtml("更多")') && bar.includes('tHtml("收起")'));
  // <=9 roles: More disabled but still rendered (three buttons always).
  assert.ok(bar.includes('${cueHasMoreAgents ? "" : "disabled"}'));
  assert.ok(!mainSource.includes("cue-agent-bar-ops"));
  assert.ok(!mainSource.includes("cue-agent-ops-flow"));
});

test("mobile chips three columns, desktop adapts, ops row three columns", () => {
  assert.match(
    cssSource,
    /\.cue-agent-bar\.is-mobile \.cue-agent-pills \{\s*grid-template-columns: repeat\(3, minmax\(0, 1fr\)\);/
  );
  const base = cssSource.match(/\.cue-agent-pills \{([^}]*)\}/)[1];
  assert.match(base, /repeat\(auto-fill, minmax\(148px, 1fr\)\)/);
  assert.doesNotMatch(base, /repeat\(auto-fit/);
  assert.doesNotMatch(base, /repeat\(3/);
  assert.match(
    cssSource,
    /\.cue-agent-ops-row \{\s*display: grid;\s*grid-template-columns: repeat\(3, minmax\(0, 1fr\)\);/
  );
  assert.doesNotMatch(cssSource, /max-width: min\(46%/);
});

test("expanded area is height-capped with internal scrolling", () => {
  const expanded = cssSource.match(
    /\.cue-agent-bar\.expanded \.cue-agent-pills \{([^}]*)\}/
  )[1];
  assert.match(expanded, /max-height: min\(50vh/);
  assert.match(expanded, /overflow-y: auto/);
  // Mobile collapsed: no cap (strict 9 all visible). Desktop collapsed:
  // ~3-row cap. Mobile expanded cap is lower than desktop's.
  assert.doesNotMatch(
    cssSource,
    /^\.cue-agent-bar\.collapsed \.cue-agent-pills \{/m
  );
  const desktopCollapsed = cssSource.match(
    /\.cue-agent-bar\.collapsed:not\(\.is-mobile\) \.cue-agent-pills \{([^}]*)\}/
  )[1];
  assert.match(desktopCollapsed, /max-height: min\(20vh, 118px\)/);
  assert.match(desktopCollapsed, /overflow-y: auto/);
  assert.match(
    cssSource,
    /\.cue-agent-bar\.is-mobile\.expanded \.cue-agent-pills \{\s*max-height: min\(42vh, 360px\);/
  );
});

test("layout guard script passes (it also runs in the build chain)", () => {
  const result = spawnSync(
    process.execPath,
    [join(repoRoot, "scripts/check-cue-agent-layout.mjs")],
    { encoding: "utf8" }
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
