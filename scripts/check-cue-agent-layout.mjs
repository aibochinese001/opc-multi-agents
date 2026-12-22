#!/usr/bin/env node
// Regression guard for the Cue direct-chat role chip bar layout.
//
// Background: the sync / add-role buttons used to live in a separate
// right-hand column (.cue-agent-bar-ops, flex-shrink: 0) next to the
// chips, and each chip was capped at max-width: min(46%, 240px). On a
// phone that mathematically forced two chip columns, left a large blank
// area on the right, and floated the buttons mid-height. The fix puts
// the label + expand toggle in a compact head row and appends the two
// action buttons after the last chip in the same grid flow: three
// columns on mobile, width-adaptive columns on desktop, capped height
// with internal scrolling in both collapsed and expanded states.
//
// This check is wired into `npm run build` (npm test is not run by CI),
// so a layout regression fails packaging instead of shipping.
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
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));

const errors = [];
const check = (ok, message) => {
  if (!ok) errors.push(message);
};

// --- DOM order inside the role bar -------------------------------------
const barStart = main.indexOf("const cueAgentBarHtml");
const barEnd = main.indexOf("return renderDirectChatShell", barStart);
check(barStart > 0 && barEnd > barStart, "cueAgentBarHtml block not found");
const bar = main.slice(barStart, barEnd);

check(
  !main.includes("cue-agent-bar-ops") && !css.includes("cue-agent-bar-ops"),
  "separate right-hand .cue-agent-bar-ops column is back"
);

const order = [
  ["cue-agent-bar-head", "label head row"],
  ["cue-toggle-agents-btn", "expand toggle in the head row"],
  ['class="cue-agent-pills"', "chips container"],
  ["data-select-cue-agent", "role chips"],
  ["cue-agent-ops-flow", "in-flow action wrapper after the chips"],
  ["cue-sync-agents-btn", "sync button"],
  ["cue-toggle-role-form-btn", "add-role button"],
];
let lastIdx = -1;
for (const [needle, label] of order) {
  const idx = bar.indexOf(needle);
  check(idx > lastIdx, `${label} (${needle}) missing or out of order in role bar`);
  if (idx > lastIdx) lastIdx = idx;
}
// Both action buttons must be inside the pills container, after the chips:
// nothing but the closing tags of the flow may follow the add-role button
// before the role composer markup.
const afterAddRole = bar.slice(bar.indexOf("cue-toggle-role-form-btn"));
check(
  afterAddRole.indexOf("cue-role-composer") > afterAddRole.indexOf("</div>"),
  "action buttons are not the last elements of the chips flow"
);

// --- CSS rules ----------------------------------------------------------
function ruleBody(selector, occurrence = 0) {
  // Anchor at line start so ".group-messages" does not match the tail of
  // ".mobile-shell .group-messages" etc.
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`^${escaped} \\{([^}]*)\\}`, "gm");
  const bodies = [...css.matchAll(re)].map((m) => m[1]);
  return bodies[occurrence] ?? "";
}

const basePills = ruleBody(".cue-agent-pills");
check(/display:\s*grid/.test(basePills), "desktop .cue-agent-pills is not a grid");
check(
  /grid-template-columns:\s*repeat\(auto-fit,\s*minmax\(/.test(basePills),
  "desktop .cue-agent-pills must adapt columns to width via auto-fit minmax"
);
check(
  !/repeat\(3/.test(basePills),
  "desktop .cue-agent-pills must not be locked to repeat(3, ...)"
);

const mobilePills = ruleBody(".cue-agent-bar.is-mobile .cue-agent-pills");
check(
  /grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(mobilePills),
  "mobile role chips must be exactly repeat(3, minmax(0, 1fr))"
);
check(
  /@media \(max-width: 640px\) \{[^}]*\.cue-agent-pills \{\s*grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/.test(
    css
  ),
  "narrow-window (<=640px) role chips must also be three columns"
);

const mobileOps = ruleBody(".cue-agent-bar.is-mobile .cue-agent-ops-flow");
check(
  /grid-column:\s*span 2/.test(mobileOps),
  "mobile sync/add-role wrapper must span 2 columns so both stay on the last row"
);
check(
  /display:\s*contents/.test(ruleBody(".cue-agent-ops-flow")),
  "desktop action wrapper must dissolve (display: contents) into the adaptive grid"
);

const collapsed = ruleBody(".cue-agent-bar.collapsed .cue-agent-pills");
check(
  /max-height:\s*min\(/.test(collapsed) && /overflow-y:\s*auto/.test(collapsed),
  "collapsed role area must be height-capped with internal scrolling"
);
const expanded = ruleBody(".cue-agent-bar.expanded .cue-agent-pills");
check(
  /max-height:\s*min\(50vh/.test(expanded) && /overflow-y:\s*auto/.test(expanded),
  "expanded role area must stay capped (~50vh) with internal scrolling"
);
check(!/max-height:\s*none/.test(expanded), "expanded role area must not be uncapped");

// Truncation chain: grid minmax(0,1fr) -> wrap/button min-width: 0 -> ellipsis.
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
