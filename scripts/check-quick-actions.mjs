#!/usr/bin/env node
// Regression guard: every rendered data-quick-action / data-desktop-quick-action
// value must have a click binding that handles that value. Rendered
// data-yunzhi-url external entries (IDE / Merchant / Agent Guide) must
// likewise keep their generic binding to open_external_url, and the
// Agent Guide entry must stay rendered on both mobile and desktop.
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

// Yunzhi external entries: rendered data-yunzhi-url buttons are dead
// without the generic [data-yunzhi-url] binding that opens them via
// open_external_url (system browser, not an in-app WebView).
const yunzhiUrls = [...source.matchAll(/data-yunzhi-url="([^"]+)"/g)].map(
  (m) => m[1]
);
for (const url of yunzhiUrls) {
  if (!url.startsWith("https://")) {
    missing.push(`data-yunzhi-url rendered with non-https URL: ${url}`);
  }
}
if (yunzhiUrls.length > 0) {
  const binding = source.match(
    /querySelectorAll(?:<[^>]+>)?\(\s*["'`]\[data-yunzhi-url\]["'`]\)/
  );
  const handlerBody = binding ? source.slice(binding.index, binding.index + 800) : "";
  if (!binding || !handlerBody.includes("open_external_url")) {
    missing.push('data-yunzhi-url entries without an open_external_url binding');
  }
  // Agent Guide ships on mobile Me tab + desktop topbar (向导).
  const guideCount = yunzhiUrls.filter((u) => u === "https://muse.yunzhi.dev").length;
  if (guideCount !== 2) {
    missing.push(
      `智能体向导 entry (https://muse.yunzhi.dev) rendered ${guideCount} time(s), expected exactly 2 (mobile Me tab + desktop topbar)`
    );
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
  `check-quick-actions: OK - ${renderedCount} rendered quick-action value(s) all have bindings, ${yunzhiUrls.length} yunzhi external entr(ies) bound (${target})`
);
