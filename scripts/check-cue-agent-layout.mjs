#!/usr/bin/env node
// Regression guard for the Cue direct-chat role chip bar layout.
//
// Spec (El): mobile defaults to 3 columns x 3 rows = 9 roles, then one
// always-visible ops row below: More / Sync Agents / + Role. More
// expands to all roles (3-column flow, height-capped, internally
// scrolled so the message area keeps its height) and becomes Collapse;
// the ops row stays put. With at most 9 roles More is disabled (not
// hidden) so the three-button row keeps its shape. A selected role
// beyond the first 9 is swapped into the last visible slot so it is
// never hidden while collapsed. Desktop differs deliberately:
// width-adaptive auto-fill columns, collapsed renders all roles in an
// approximately three-row capped scroll area scrolled to the selected
// role (a narrow <=640px desktop window gets three columns but not
// the strict mobile 9); the ops row stays outside the scroll area.
//
// History: the buttons once lived in a fixed right-hand column (two
// chip columns, blank right side), then in the chips flow itself; both
// are locked out below.
//
// Wired into `npm run build` (npm test is not run by CI), so a layout
// regression fails packaging instead of shipping.
//
// Usage: node scripts/check-cue-agent-layout.mjs [repo-root]
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(dirname(fileURLToPath(import.meta.url)), "..");

const main = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const css = readFileSync(join(repoRoot, "src/styles.css"), "utf8");
const helper = readFileSync(join(repoRoot, "src/cueAgentBar.ts"), "utf8");
const en = readFileSync(join(repoRoot, "src/locales/en.ts"), "utf8");
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));

const errors = [];
const check = (ok, message) => {
  if (!ok) errors.push(message);
};

// --- Collapsed limit: exactly 9, active role swapped into view ---------
check(
  /export const CUE_AGENT_COLLAPSED_LIMIT = 9;/.test(helper),
  "collapsed role limit must stay exactly 9 (3 columns x 3 rows)"
);
check(
  /agents\.slice\(0, CUE_AGENT_COLLAPSED_LIMIT\)/.test(helper),
  "collapsed rendering must slice to the 9-role limit"
);
check(
  /activeIndex >= CUE_AGENT_COLLAPSED_LIMIT/.test(helper) &&
    /visible\[CUE_AGENT_COLLAPSED_LIMIT - 1\] = agents\[activeIndex\]/.test(helper),
  "a selected role beyond the first 9 must be swapped into the last visible slot"
);
check(
  /!strictLimit \|\| expanded \|\| agents\.length <= CUE_AGENT_COLLAPSED_LIMIT/.test(helper),
  "desktop (non-strict), expanded, or at most 9 roles must show every role"
);
check(
  main.includes('from "./cueAgentBar"') &&
    main.includes(
      "visibleCueAgents(cueAgents, activeCueUid, cueAgentsExpanded, cueBarIsMobile)"
    ),
  "main.ts must render the visibleCueAgents() result, not the raw list"
);
check(
  main.includes("cueAgents.length > CUE_AGENT_COLLAPSED_LIMIT"),
  "main.ts must derive has-more from the same 9-role limit"
);

// --- DOM order: head, chips, then the independent ops row ---------------
const barStart = main.indexOf("const cueAgentBarHtml");
const barEnd = main.indexOf("return renderDirectChatShell", barStart);
check(barStart > 0 && barEnd > barStart, "cueAgentBarHtml block not found");
const bar = main.slice(barStart, barEnd);

for (const dead of ["cue-agent-bar-ops", "cue-agent-ops-flow"]) {
  check(
    !main.includes(dead) && !css.includes(dead),
    `old ${dead} layout is back`
  );
}

const order = [
  ["cue-agent-bar-head", "label head row"],
  ['class="cue-agent-pills"', "chips container"],
  ["data-select-cue-agent", "role chips"],
  ["cue-agent-ops-row", "independent ops row below the chips"],
  ["cue-toggle-agents-btn", "More/Collapse button first in ops row"],
  ["cue-sync-agents-btn", "Sync Agents button second in ops row"],
  ["cue-toggle-role-form-btn", "+ Role button third in ops row"],
];
let lastIdx = -1;
for (const [needle, label] of order) {
  const idx = bar.indexOf(needle);
  check(idx > lastIdx, `${label} (${needle}) missing or out of order in role bar`);
  if (idx > lastIdx) lastIdx = idx;
}
// The ops row is a sibling after the chips container closes, not a grid
// item inside it: the pills div must close immediately before it.
check(
  /<\/div>\s*<div class="cue-agent-ops-row">/.test(bar),
  "ops row must sit below/outside the chips container"
);
// More/Collapse label switch, and More disabled (still rendered) when
// there are at most 9 roles, so all three buttons are always visible.
check(
  bar.includes('tHtml("更多")') && bar.includes('tHtml("收起")'),
  "toggle must read 更多 collapsed / 收起 expanded"
);
check(
  bar.includes('${cueHasMoreAgents ? "" : "disabled"}'),
  "More must be disabled (not hidden) when total roles <= 9"
);
// No post-render hide/scroll fixup may hide the toggle again.
check(
  !main.includes("cueToggleAgentsBtn.style.display"),
  "toggle must never be hidden by post-render fixup"
);
// Desktop collapsed scrolls the selected chip into view; mobile must
// not need it (slicing guarantees visibility), so the fixup is gated
// on the bar not being mobile.
check(
  main.includes('closest(".cue-agent-bar")?.classList.contains("is-mobile")') &&
    main.includes("cueAgentPills.scrollTop ="),
  "desktop collapsed must scroll the selected role into view"
);
// Ellipsis is the last resort for English labels; title carries the
// full text.
check(
  bar.includes('title="${tHtml("同步 Agent")}"'),
  "Sync Agents button needs a title fallback for truncated labels"
);

// --- English labels (i18n guard covers missing keys; lock the wording) --
for (const pair of [
  '"更多": "More"',
  '"收起": "Collapse"',
  '"同步 Agent": "Sync Agents"',
  '"+ 角色": "+ Role"',
]) {
  check(en.includes(pair), `en.ts must keep ${pair}`);
}

// --- CSS rules ----------------------------------------------------------
function ruleBody(selector, occurrence = 0) {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`^${escaped} \\{([^}]*)\\}`, "gm");
  const bodies = [...css.matchAll(re)].map((m) => m[1]);
  return bodies[occurrence] ?? "";
}

const basePills = ruleBody(".cue-agent-pills");
check(/display:\s*grid/.test(basePills), "desktop .cue-agent-pills is not a grid");
check(
  /grid-template-columns:\s*repeat\(auto-fill,\s*minmax\(148px,\s*1fr\)\)/.test(basePills),
  "desktop .cue-agent-pills must adapt columns via auto-fill minmax(148px, 1fr)"
);
check(
  !/repeat\(auto-fit/.test(basePills),
  "desktop columns must be auto-fill, not auto-fit (few roles would stretch full width)"
);
check(
  !/repeat\(3/.test(basePills),
  "desktop .cue-agent-pills must not be locked to repeat(3, ...)"
);

check(
  /grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(
    ruleBody(".cue-agent-bar.is-mobile .cue-agent-pills")
  ),
  "mobile role chips must be exactly repeat(3, minmax(0, 1fr))"
);
check(
  /@media \(max-width: 640px\) \{[^}]*\.cue-agent-pills \{\s*grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(
    css
  ),
  "narrow-window (<=640px) role chips must also be three columns"
);

// Mobile collapsed: sliced to 9, no cap/scroll hiding any of them.
// Desktop collapsed: all roles, ~3-row cap with internal scrolling.
check(
  ruleBody(".cue-agent-bar.collapsed .cue-agent-pills") === "",
  "no generic collapsed cap may apply to mobile (strict 9, all visible)"
);
check(
  !/\.cue-agent-bar\.is-mobile\.collapsed|\.cue-agent-bar\.collapsed\.is-mobile/.test(css),
  "mobile collapsed must not get a height cap/scroll rule"
);
const desktopCollapsed = ruleBody(
  ".cue-agent-bar.collapsed:not(.is-mobile) .cue-agent-pills"
);
check(
  /max-height:\s*min\(20vh,\s*118px\)/.test(desktopCollapsed) &&
    /overflow-y:\s*auto/.test(desktopCollapsed),
  "desktop collapsed must cap at ~3 rows with internal scrolling"
);
const expanded = ruleBody(".cue-agent-bar.expanded .cue-agent-pills");
check(
  /max-height:\s*min\(50vh/.test(expanded) && /overflow-y:\s*auto/.test(expanded),
  "expanded role area must stay capped (~50vh) with internal scrolling"
);
check(!/max-height:\s*none/.test(expanded), "expanded role area must not be uncapped");
check(
  /max-height:\s*min\(42vh,\s*360px\)/.test(
    ruleBody(".cue-agent-bar.is-mobile.expanded .cue-agent-pills")
  ),
  "mobile expanded cap must be min(42vh, 360px) (ops row takes height too)"
);

// Ops row: three equal columns; buttons cannot overflow their column.
const opsRow = ruleBody(".cue-agent-ops-row");
check(/display:\s*grid/.test(opsRow), "ops row must be a grid");
check(
  /grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(opsRow),
  "ops row must be three equal minmax(0, 1fr) columns"
);
const opBtn = ruleBody(".cue-agent-ops-row .cue-agent-op-btn");
check(/min-width:\s*0/.test(opBtn), "ops buttons need min-width: 0");
check(
  /white-space:\s*nowrap/.test(opBtn) && /text-overflow:\s*ellipsis/.test(opBtn),
  "ops button labels (More/Sync Agents/+ Role) must truncate, not overflow"
);
check(
  /opacity/.test(ruleBody(".cue-agent-ops-row .cue-agent-op-btn:disabled")),
  "disabled More (<=9 roles) needs a visible disabled style"
);

// Truncation chain for chip names; message area cannot be squeezed out.
check(
  !/max-width:\s*min\(46%/.test(css),
  "chip max-width: min(46%, ...) cap is back (forces two columns)"
);
check(/min-width:\s*0/.test(ruleBody(".cue-agent-pill-wrap")), "chip wrap needs min-width: 0");
check(/min-width:\s*0/.test(ruleBody(".cue-agent-pill-btn")), "chip button needs min-width: 0");
const nameRule = ruleBody(".cue-agent-name");
check(
  /text-overflow:\s*ellipsis/.test(nameRule) && /white-space:\s*nowrap/.test(nameRule),
  "role name must truncate with ellipsis"
);
check(
  /grid-column:\s*1 \/ -1/.test(ruleBody(".cue-agent-empty")),
  "empty state must span the full grid width"
);
check(
  /min-height:\s*0/.test(ruleBody(".group-messages")),
  ".group-messages needs min-height: 0 so the role bar cannot squeeze it out"
);

// --- Execute the visibility model (not just regex over it) -------------
// Plain node cannot import the .ts helper in the build chain, so strip
// its (erasable) type annotations and evaluate the real function. If
// the helper grows non-erasable syntax this fails loudly here instead
// of silently skipping the model cases.
try {
  const js = helper
    .replace(/^export /gm, "")
    .replace(/<T extends \{ agentUid: string \}>/, "")
    .replace(/: readonly T\[\]/g, "")
    .replace(/: string/g, "")
    .replace(/: boolean/g, "")
    .replace(/\): T\[\] \{/, ") {");
  const model = new Function(
    `${js}; return { limit: CUE_AGENT_COLLAPSED_LIMIT, fn: visibleCueAgents };`
  )();
  const mk = (n) => Array.from({ length: n }, (_, i) => ({ agentUid: `a${i + 1}` }));
  const uids = (list) => list.map((a) => a.agentUid).join(",");
  check(model.limit === 9, `model limit is ${model.limit}, must be 9`);
  check(uids(model.fn(mk(0), "", false, true)) === "", "0 roles collapsed must show none");
  check(
    uids(model.fn(mk(9), "a9", false, true)) === uids(mk(9)),
    "9 roles mobile-collapsed must show all 9 in order"
  );
  check(
    uids(model.fn(mk(14), "a3", false, true)) === uids(mk(9)),
    "14 roles mobile-collapsed must show exactly the first 9"
  );
  check(
    uids(model.fn(mk(14), "a12", false, true)) === "a1,a2,a3,a4,a5,a6,a7,a8,a12",
    "selected a12 mobile-collapsed must occupy the 9th slot after the first 8"
  );
  check(
    uids(model.fn(mk(14), "a12", true, true)) === uids(mk(14)),
    "expanded must show all roles in original order"
  );
  check(
    uids(model.fn(mk(14), "a12", false, false)) === uids(mk(14)),
    "desktop collapsed (non-strict) must render all roles for capped scrolling"
  );
} catch (e) {
  errors.push(`visibility model execution failed: ${e.message}`);
}

// --- No later CSS may override the ops row / scroll structure ----------
check(
  !css.includes(".cue-agent-pills .cue-agent-ops-row") &&
    !css.includes(".cue-agent-pills .cue-agent-op-btn"),
  "ops row/buttons must not be styled as inside the scrolling chips area"
);
for (const sel of [
  ".cue-agent-ops-row",
  ".cue-agent-bar.expanded .cue-agent-pills",
  ".cue-agent-bar.is-mobile .cue-agent-pills",
]) {
  const escaped = sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const bodies = [...css.matchAll(new RegExp(`^${escaped} \\{([^}]*)\\}`, "gm"))];
  check(bodies.length === 1, `${sel} must have exactly one rule, found ${bodies.length}`);
}
check(
  !/\.cue-agent-ops-row[^{]*\{[^}]*display:\s*(none|contents)/.test(css),
  "ops row must never be display:none/contents (three buttons always visible)"
);
check(
  !/overflow/.test(opsRow),
  "ops row itself must not become a scroll container"
);

// --- Build wiring -------------------------------------------------------
check(
  (pkg.scripts?.build ?? "").includes("check-cue-agent-layout.mjs"),
  "package.json build chain must run check-cue-agent-layout.mjs"
);

if (errors.length > 0) {
  console.error("cue-agent layout check failed:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log("cue-agent layout check passed");
