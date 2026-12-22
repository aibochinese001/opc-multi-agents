import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const mainSource = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const cssSource = readFileSync(join(repoRoot, "src/styles.css"), "utf8");

// Regression: on mobile the Cue role chips rendered two-per-row with a
// large blank area on the right and the sync / add-role buttons floating
// mid-height, because the buttons lived in a fixed right-hand column and
// each chip was capped at max-width: min(46%, 240px). Chips must flow
// three-per-row on mobile with both buttons last in the same flow; the
// build-chain guard (scripts/check-cue-agent-layout.mjs) locks the rest.
test("sync and add-role buttons are the last elements of the chips flow", () => {
  const barStart = mainSource.indexOf("const cueAgentBarHtml");
  const bar = mainSource.slice(
    barStart,
    mainSource.indexOf("return renderDirectChatShell", barStart)
  );
  const order = [
    "cue-agent-bar-head",
    "cue-toggle-agents-btn",
    'class="cue-agent-pills"',
    "data-select-cue-agent",
    "cue-agent-ops-flow",
    "cue-sync-agents-btn",
    "cue-toggle-role-form-btn",
  ].map((needle) => bar.indexOf(needle));
  assert.ok(order.every((idx) => idx >= 0), `missing element: ${order}`);
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.ok(!mainSource.includes("cue-agent-bar-ops"));
});

test("mobile chips are three columns, desktop adapts to width", () => {
  assert.match(
    cssSource,
    /\.cue-agent-bar\.is-mobile \.cue-agent-pills \{\s*grid-template-columns: repeat\(3, minmax\(0, 1fr\)\);/
  );
  const base = cssSource.match(/\.cue-agent-pills \{([^}]*)\}/)[1];
  assert.match(base, /repeat\(auto-fit, minmax\(/);
  assert.doesNotMatch(base, /repeat\(3/);
  assert.doesNotMatch(cssSource, /max-width: min\(46%/);
});

test("layout guard script passes (it also runs in the build chain)", () => {
  const result = spawnSync(
    process.execPath,
    [join(repoRoot, "scripts/check-cue-agent-layout.mjs")],
    { encoding: "utf8" }
  );
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
