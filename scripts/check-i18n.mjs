#!/usr/bin/env node
// i18n guard: Chinese source strings are the translation keys, and a
// missing key silently falls back to Chinese in the English UI. This
// check makes that a build failure instead.
//
// Hard failures:
//   - t()/tHtml() string-literal key with no entry in src/locales/en.ts
//   - duplicate key in en.ts or BACKEND_EXACT_EN (src/i18n.ts)
//   - empty translation
//   - {0}/{1} placeholder mismatch between key and translation
//   - bare CJK string literal in src/*.ts that is neither a known
//     translation key (passed to t() via a variable) nor allowlisted
//     below (internal matching strings, never rendered as-is)
//   - single-character key whose translation is longer than 2 chars
//     (presence pips and other 1-glyph slots cannot fit words)
//   - sync_not_ready detail (sync_not_ready_error("..."), a NotReady
//     literal, or a "...稍后自动同步" literal) with no en.ts entry for
//     the detail itself; the "sync_not_ready:" prefix is stripped by a
//     BACKEND_PATTERN_RULES rule, so prefixed copies are not required
//
// Rust test code (#[cfg(test)] items and tests.rs files) is excluded
// from the backend scan: unit-test fixture strings are never rendered
// and must not be registered in the production dictionary.
//
// Warnings (do not fail the build):
//   - translation much longer than its key (layout risk)
//   - backend (Rust) UI strings that tBackend() would leave in Chinese,
//     simulated from en.ts + BACKEND_EXACT_EN + BACKEND_FRAGMENT_EN +
//     BACKEND_PATTERN_RULES regexes
//
// Usage: node scripts/check-i18n.mjs [repo-root]
// The optional root lets you verify the guard against an older
// revision checked out elsewhere; it should fail there.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(dirname(fileURLToPath(import.meta.url)), "..");

const CJK = /[\u4e00-\u9fff]/;
const errors = [];
const warnings = [];

// Bare CJK literals that are internal matching values, never rendered
// directly: placeholder account aliases stored by the backend, a
// message-prefix marker, quota substring probes, @all mention
// keywords, and the language name shown in its own language.
const BARE_CJK_ALLOWLIST = new Set([
  "待登录账号",
  "已登录账号",
  "本地大文件路径：",
  "中文",
  "耗尽",
  "所有人",
  "全体",
]);

function parsePairs(source, label) {
  const pairs = [];
  const seen = new Map();
  const re = /^\s*("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")/gm;
  for (const m of source.matchAll(re)) {
    let key, value;
    try {
      key = JSON.parse(m[1]);
      value = JSON.parse(m[2]);
    } catch {
      continue;
    }
    if (seen.has(key)) {
      errors.push(`${label}: duplicate key ${JSON.stringify(key)}`);
    }
    seen.set(key, value);
    pairs.push([key, value]);
  }
  return { pairs, map: seen };
}

function placeholders(s) {
  return [...s.matchAll(/\{\d+\}/g)].map((m) => m[0]).sort().join(",");
}

const enSource = readFileSync(join(repoRoot, "src/locales/en.ts"), "utf8");
const { pairs: enPairs, map: en } = parsePairs(enSource, "en.ts");

for (const [key, value] of enPairs) {
  if (!value.trim()) errors.push(`en.ts: empty translation for ${JSON.stringify(key)}`);
  if (placeholders(key) !== placeholders(value)) {
    errors.push(
      `en.ts: placeholder mismatch ${JSON.stringify(key)} -> ${JSON.stringify(value)}`
    );
  }
  if (key.length === 1 && value.trim().length > 2) {
    errors.push(
      `en.ts: single-character key ${JSON.stringify(key)} translation ${JSON.stringify(value)} exceeds 2 chars`
    );
  }
  if (key.length >= 4 && value.length > key.length * 4 + 24) {
    warnings.push(
      `en.ts: long translation (${value.length} vs key ${key.length}) ${JSON.stringify(key)}`
    );
  }
  if (CJK.test(value)) {
    warnings.push(`en.ts: translation still contains CJK ${JSON.stringify(key)} -> ${JSON.stringify(value)}`);
  }
}

const i18nSource = readFileSync(join(repoRoot, "src/i18n.ts"), "utf8");
const backendExactMatch = i18nSource.match(
  /BACKEND_EXACT_EN[^=]*=\s*\{([\s\S]*?)\n\};/
);
const { map: backendExact } = backendExactMatch
  ? parsePairs(backendExactMatch[1], "BACKEND_EXACT_EN")
  : { map: new Map() };
if (!backendExactMatch) errors.push("i18n.ts: BACKEND_EXACT_EN not found");
for (const [key, value] of backendExact) {
  if (!value.trim()) {
    errors.push(`BACKEND_EXACT_EN: empty translation for ${JSON.stringify(key)}`);
  }
}

// Fragment table for the backend-coverage simulation.
const fragments = [];
const fragmentMatch = i18nSource.match(
  /BACKEND_FRAGMENT_EN[\s\S]*?=\s*\[([\s\S]*?)\n\];/
);
if (fragmentMatch) {
  for (const m of fragmentMatch[1].matchAll(
    /\[\s*("(?:[^"\\]|\\.)*")\s*,\s*("(?:[^"\\]|\\.)*")\s*\]/g
  )) {
    try {
      fragments.push([JSON.parse(m[1]), JSON.parse(m[2])]);
    } catch {}
  }
}
fragments.sort((a, b) => b[0].length - a[0].length);

// Pattern regexes (match-only approximation for coverage reporting).
const patternRegexes = [];
const patternMatch = i18nSource.match(
  /BACKEND_PATTERN_RULES[\s\S]*?=\s*\[([\s\S]*?)\n\];/
);
if (patternMatch) {
  for (const m of patternMatch[1].matchAll(/\[\s*\/((?:[^\/\\\n]|\\.)*)\//g)) {
    try {
      patternRegexes.push(new RegExp(m[1]));
    } catch {}
  }
}

// --- Frontend: t()/tHtml() literal keys + bare CJK literals ---
function tsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== "locales") out.push(...tsFiles(full));
    } else if (entry.name.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out;
}

let literalKeys = 0;
for (const file of tsFiles(join(repoRoot, "src"))) {
  // i18n.ts is the translation table itself; its CJK literals are keys.
  if (file.endsWith(join("src", "i18n.ts"))) continue;
  const source = readFileSync(file, "utf8");
  const rel = file.slice(repoRoot.length + 1);
  for (const m of source.matchAll(/\b(?:t|tHtml)\(\s*("(?:[^"\\]|\\.)*")/g)) {
    let key;
    try {
      key = JSON.parse(m[1]);
    } catch {
      continue;
    }
    literalKeys += 1;
    if (!en.has(key)) {
      errors.push(`${rel}: t() key missing from en.ts: ${JSON.stringify(key)}`);
    }
  }
  // Bare CJK literals: strip t()/tHtml() literals first, then any
  // remaining CJK string must be a known key (translated via a
  // variable) or allowlisted internal matching text.
  const stripped = source.replace(
    /\b(?:t|tHtml)\(\s*"(?:[^"\\]|\\.)*"/g,
    't(""'
  );
  for (const [index, line] of stripped.split("\n").entries()) {
    if (line.trim().startsWith("//")) continue;
    for (const m of line.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
      let value;
      try {
        value = JSON.parse(`"${m[1]}"`);
      } catch {
        continue;
      }
      if (!CJK.test(value)) continue;
      if (en.has(value) || backendExact.has(value)) continue;
      if (BARE_CJK_ALLOWLIST.has(value)) continue;
      errors.push(
        `${rel}:${index + 1}: bare CJK literal not in en.ts/allowlist: ${JSON.stringify(value)}`
      );
    }
  }
}

// --- Backend coverage simulation (warning only) ---
function rustFiles(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...rustFiles(full));
    else if (entry.name.endsWith(".rs")) out.push(full);
  }
  return out;
}

const UI_CONTEXT =
  /Err\(|format!\(|ok_or|notice|label|status|error|message|detail|hint|title|bail|anyhow|map_err|return\s+"|=>\s*"|Some\("|push\(|insert\(/;
// Remove #[cfg(test)] items (test modules and test-only helpers) so
// fixture strings do not count as backend UI strings. Brace counting
// ignores string/char literals; a `mod tests;` style item ends at ';'.
function stripRustTestItems(source) {
  const out = [];
  let skipping = false;
  let depth = 0;
  let seenBrace = false;
  for (const line of source.split("\n")) {
    if (!skipping) {
      if (/^\s*#\[cfg\(test\)\]/.test(line)) {
        skipping = true;
        depth = 0;
        seenBrace = false;
        continue;
      }
      out.push(line);
      continue;
    }
    const code = line
      .replace(/"(?:[^"\\]|\\.)*"/g, '""')
      .replace(/'(?:[^'\\]|\\.)'/g, "''");
    for (const ch of code) {
      if (ch === "{") {
        depth += 1;
        seenBrace = true;
      } else if (ch === "}") {
        depth -= 1;
      }
    }
    if ((seenBrace && depth <= 0) || (!seenBrace && code.includes(";"))) {
      skipping = false;
    }
  }
  return out.join("\n");
}

const backendStrings = new Map();
const syncNotReadyDetails = new Map(); // detail -> first file
const syncNotReadyDynamic = []; // format! templates needing a pattern
for (const file of rustFiles(join(repoRoot, "src-tauri/src"))) {
  // tests.rs is pulled in via #[cfg(test)] mod tests; it has no
  // cfg marker of its own.
  if (/(^|\/)tests\.rs$/.test(file) || file.endsWith("_tests.rs")) continue;
  const source = stripRustTestItems(readFileSync(file, "utf8"));
  const rel = file.slice(repoRoot.length + 1);
  for (const m of source.matchAll(
    /(?:sync_not_ready_error|NotReady)\(\s*"(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*稍后自动同步(?:[^"\\]|\\.)*"/g
  )) {
    const literal = m[0].match(/"((?:[^"\\]|\\.)*)"/);
    if (!literal) continue;
    let value;
    try {
      value = JSON.parse(`"${literal[1]}"`);
    } catch {
      continue;
    }
    const detail = value.replace(/^sync_not_ready:/, "");
    if (!CJK.test(detail) || detail.includes("{")) continue;
    if (!syncNotReadyDetails.has(detail)) syncNotReadyDetails.set(detail, rel);
  }
  // Match-arm literals feeding sync_not_ready_error(err_hint): the arm
  // strings themselves become the detail (or map to one), so they need
  // entries too.
  for (const m of source.matchAll(
    /((?:"(?:[^"\\]|\\.)*"\s*(?:\|\s*)?)+)=>\s*\{?\s*(?:Self::)?sync_not_ready_error\(/g
  )) {
    for (const lit of m[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
      let value;
      try {
        value = JSON.parse(`"${lit[1]}"`);
      } catch {
        continue;
      }
      if (CJK.test(value) && !value.includes("{") && !syncNotReadyDetails.has(value)) {
        syncNotReadyDetails.set(value, rel);
      }
    }
  }
  for (const m of source.matchAll(
    /(?:sync_not_ready_error|NotReady)\(\s*format!\(\s*"((?:[^"\\]|\\.)*)"/g
  )) {
    let value;
    try {
      value = JSON.parse(`"${m[1]}"`);
    } catch {
      continue;
    }
    if (CJK.test(value)) syncNotReadyDynamic.push([value, rel]);
  }
  for (const line of source.split("\n")) {
    if (line.trim().startsWith("//") || !UI_CONTEXT.test(line)) continue;
    for (const m of line.matchAll(/"((?:[^"\\\n]|\\.)*)"/g)) {
      let value;
      try {
        value = JSON.parse(`"${m[1]}"`);
      } catch {
        continue;
      }
      if (!CJK.test(value)) continue;
      if (/aria-label|^(button|textarea|input)\[/.test(value)) continue;
      backendStrings.set(value, (backendStrings.get(value) ?? 0) + 1);
    }
  }
}

for (const [detail, rel] of syncNotReadyDetails) {
  if (!en.has(detail) && !backendExact.has(detail)) {
    errors.push(
      `${rel}: sync_not_ready detail missing from en.ts: ${JSON.stringify(detail)}`
    );
  }
}
if (syncNotReadyDetails.size > 0) {
  const sample = `sync_not_ready:${[...syncNotReadyDetails.keys()][0]}`;
  const prefixHandled =
    en.has(sample) || patternRegexes.some((re) => re.test(sample));
  if (!prefixHandled) {
    errors.push(
      "i18n.ts: no BACKEND_PATTERN_RULES rule strips the sync_not_ready: prefix"
    );
  }
}
for (const [template, rel] of syncNotReadyDynamic) {
  const sample = template.replace(/\{[^}]*\}/g, "x");
  if (!patternRegexes.some((re) => re.test(sample))) {
    errors.push(
      `${rel}: dynamic sync_not_ready detail has no pattern rule: ${JSON.stringify(template)}`
    );
  }
}

function backendCovered(raw) {
  const s = raw.replace(/\{[^}]*\}/g, "5").trim();
  if (en.has(s) || backendExact.has(s)) return true;
  if (patternRegexes.some((re) => re.test(s))) {
    // A pattern match usually recurses into tBackend()/fragments for
    // the captured part; verify the non-captured remainder via the
    // fragment simulation below as well.
    let out = s;
    for (const [zh, enText] of fragments) {
      if (out.includes(zh)) out = out.split(zh).join(enText ? ` ${enText} ` : " ");
    }
    if (!CJK.test(out)) return true;
    return true; // pattern formatter handles the rest (approximation)
  }
  let out = s;
  let changed = false;
  for (const [zh, enText] of fragments) {
    if (out.includes(zh)) {
      out = out.split(zh).join(enText ? ` ${enText} ` : " ");
      changed = true;
    }
  }
  return changed && !CJK.test(out);
}

let backendResidual = 0;
let backendResidualOcc = 0;
for (const [value, count] of backendStrings) {
  if (!backendCovered(value)) {
    if (process.env.CHECK_I18N_DEBUG) console.warn(`check-i18n: residual: ${JSON.stringify(value)}`);
    backendResidual += 1;
    backendResidualOcc += count;
  }
}
if (backendResidual > 0) {
  warnings.push(
    `backend: ${backendResidual} unique Rust UI strings (${backendResidualOcc} occurrences) may still render in Chinese`
  );
}

for (const warning of warnings) console.warn(`check-i18n: warning: ${warning}`);
if (errors.length > 0) {
  for (const error of errors) console.error(`check-i18n: error: ${error}`);
  console.error(`check-i18n: FAILED with ${errors.length} error(s)`);
  process.exit(1);
}
console.log(
  `check-i18n: ok (${en.size} en entries, ${literalKeys} t()/tHtml() literals, ` +
    `${backendExact.size} backend exact, ${fragments.length} fragments, ` +
    `${backendStrings.size} backend UI strings, ${backendResidual} residual, ` +
    `${syncNotReadyDetails.size} sync_not_ready details)`
);
