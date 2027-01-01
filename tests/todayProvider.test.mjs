import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Today (Chinese web entry) restored 2027-01-02 as a generic web
// provider like WorkBuddy. These source guards keep it clickable:
// the unsupported set is the single frontend switch behind the
// greyed add-list row, disabled quick-add, category-pill filtering
// and the open-add-modal guard.
const main = readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");

test("today is not greyed out as unsupported", () => {
  const m = main.match(
    /const UNSUPPORTED_BUILTIN_PROVIDER_IDS = new Set<string>\(\[([^\]]*)\]\)/
  );
  assert.ok(m, "unsupported provider set not found");
  assert.ok(!m[1].includes('"today"'), `today must stay clickable: ${m[1]}`);
  // The still-unbindable providers stay greyed.
  assert.ok(m[1].includes('"instinct"'));
  assert.ok(m[1].includes('"manus"'));
});

test("today keeps logo and manual-confirm entry like workbuddy", () => {
  assert.ok(main.includes('today: { src: "/logos/today.png"'));
  // Manual-confirm fallback list (generic web providers).
  const m = main.match(/\["instinct"[^\]]*\]\.includes\(currentAcc\.providerId\)/);
  assert.ok(m, "manual-confirm provider list not found");
  assert.ok(m[0].includes('"today"'));
  assert.ok(m[0].includes('"workbuddy"'));
});
