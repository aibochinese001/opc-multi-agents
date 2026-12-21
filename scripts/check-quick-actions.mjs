#!/usr/bin/env node
// Regression guard: every rendered data-quick-action / data-desktop-quick-action
// value must have a click binding that handles that value.
//
// Background: a slimming commit removed the two handler blocks for these
// attributes but kept the rendered buttons, leaving dead "发起群聊" /
// "多端加密同步" / "自定义站点" entries on mobile and desktop. This check
// fails if a rendered action value has no binding again.
//
// Usage: node scripts/check-quick-actions.mjs [path-to-main.ts]
// The optional path lets you verify the guard against an older revision, e.g.
//   git show <old-rev>:src/main.ts > /tmp/old-main.ts
//   node scripts/check-quick-actions.mjs /tmp/old-main.ts   # should fail
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const target = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(repoRoot, "src", "main.ts");
const source = readFileSync(target, "utf8");

const ATTRS = ["data-quick-action", "data-desktop-quick-action"];
const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const missing = [];
let renderedCount = 0;

for (const attr of ATTRS) {
  // Values rendered into HTML templates: data-...-action="some-value".
  // (A specific binding selector would also match this pattern, but such a
  // value is rendered somewhere as well, so the set stays correct.)
  const rendered = new Set();
  for (const m of source.matchAll(new RegExp(`${attr}="([a-z0-9-]+)"`, "g"))) {
    rendered.add(m[1]);
  }
  renderedCount += rendered.size;
  if (rendered.size === 0) continue;

  // Generic binding: querySelectorAll("[data-...-action]") (any quote style,
  // optional TS generic). Keep the text following it so we can confirm the
  // handler actually branches on each rendered value.
  const genericRe = new RegExp(
    `querySelectorAll(?:<[^>]+>)?\\(\\s*["'\`]\\[${escapeRegExp(attr)}\\]["'\`]\\)`,
    "g"
  );
  const handlerBodies = [...source.matchAll(genericRe)].map((m) =>
    source.slice(m.index, m.index + 1500)
  );

  for (const value of rendered) {
    // Specific binding: [data-...-action="value"] (quotes may be escaped).
    const specific = new RegExp(
      `\\[${escapeRegExp(attr)}=\\\\?["']${escapeRegExp(value)}\\\\?["']\\]`
    ).test(source);
    if (specific) continue;

    const quoted = new RegExp(`["'\`]${escapeRegExp(value)}["'\`]`);
    const handledInGenericHandler = handlerBodies.some((body) => quoted.test(body));
    // Or an explicit comparison / switch case on the value anywhere
    // (covers handlers that delegate branching to a helper).
    const compared = new RegExp(
      `(?:===|!==|==|case)\\s*["'\`]${escapeRegExp(value)}["'\`]|["'\`]${escapeRegExp(value)}["'\`]\\s*(?:===|!==|==)`
    ).test(source);
    if (handlerBodies.length > 0 && (handledInGenericHandler || compared)) continue;

    missing.push(`${attr}="${value}"`);
  }
}

if (missing.length > 0) {
  console.error(
    `check-quick-actions: FAIL - rendered action(s) without a click binding in ${target}:`
  );
  for (const item of missing) console.error(`  - ${item}`);
  console.error(
    "Add a [data-quick-action] / [data-desktop-quick-action] handler branch for each value, or remove the rendered entry."
  );
  process.exit(1);
}

console.log(
  `check-quick-actions: OK - ${renderedCount} rendered quick-action value(s) all have bindings (${target})`
);
