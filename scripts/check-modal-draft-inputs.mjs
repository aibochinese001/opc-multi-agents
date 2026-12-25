#!/usr/bin/env node
// Guard: every modal input/textarea bound to a *Draft field must have
// an "input" listener updating the draft, or a DOM readback on save.
// History: #modal-group-name-input lost its listener in a slimming
// pass, so group rename/create silently saved the stale draft.
// Wired into `npm run build`.
//
// Matching is precise, not window-based: a listener only counts when
// it is chained directly on the querySelector("#id") call, on the
// variable that call was assigned to, or on the forEach element of a
// querySelectorAll("...#id...") list. An unrelated addEventListener
// or Draft assignment nearby must not satisfy the guard.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(dirname(fileURLToPath(import.meta.url)), "..");
const main = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));
const errors = [];

const draftInputs = new Map();
for (const m of main.matchAll(/<input[^>]*\bid="([^"]+)"[^>]*>/g)) {
  if (/Draft/.test(m[0])) draftInputs.set(m[1], /type="checkbox"/.test(m[0]));
}
for (const m of main.matchAll(/<textarea[^>]*\bid="([^"]+)"[^>]*>([\s\S]{0,200}?)<\/textarea>/g)) {
  if (/Draft/.test(m[0])) draftInputs.set(m[1], true);
}
if (draftInputs.size === 0) errors.push("no modal draft inputs found (parser broken?)");

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// querySelector<...>( "#id" ) with the id as the whole selector.
const directQuery = (id) =>
  `querySelector\\s*(?:<[^>]*>)?\\s*\\(\\s*"#${esc(id)}"\\s*\\)`;

function hasInputListener(id, checkbox = false) {
  const events = checkbox ? "(?:input|change)" : "input";
  // 1. Direct chain: querySelector("#id")?.addEventListener("input", ...)
  if (
    new RegExp(
      `${directQuery(id)}\\s*\\??\\.addEventListener\\(\\s*"${events}"`
    ).test(main)
  ) {
    return true;
  }
  // 2. Assigned variable: const el = querySelector("#id"); el?.addEventListener(...)
  //    The listener must follow within a short window with no other
  //    querySelector in between (that would rebind the evidence).
  const assignRe = new RegExp(
    `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:document\\.)?${directQuery(id)}`,
    "g"
  );
  for (const m of main.matchAll(assignRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 240);
    const listen = new RegExp(
      `^[^;]{0,80}?\\b${esc(m[1])}\\s*\\??\\.addEventListener\\(\\s*"${events}"`
    );
    if (listen.test(rest) && !rest.slice(0, rest.search(/addEventListener/)).includes("querySelector")) {
      return true;
    }
  }
  // 3. List: querySelectorAll("...#id...").forEach((el) => { el.addEventListener(...)
  //    The id must be a whole selector token (not a prefix of a
  //    longer id), and the listener must be on the forEach element.
  const listRe = new RegExp(
    `querySelectorAll\\s*(?:<[^>]*>)?\\s*\\(\\s*"[^"]*#${esc(id)}(?=[\\s,"])[^"]*"\\s*\\)\\s*\\.forEach\\(\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\s*=>\\s*\\{`,
    "g"
  );
  for (const m of main.matchAll(listRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 320);
    if (
      new RegExp(`\\b${esc(m[1])}\\s*\\.addEventListener\\(\\s*"${events}"`).test(rest)
    ) {
      return true;
    }
  }
  return false;
}

function hasDomReadback(id) {
  // Direct: somethingDraft = document.querySelector("#id")?.value
  if (
    new RegExp(
      `\\b[\\w$.]*Draft\\s*=\\s*(?:document\\.)?${directQuery(id)}\\s*\\??\\.value\\b`
    ).test(main)
  ) {
    return true;
  }
  // Assigned variable read back into a Draft within a short window:
  // const el = querySelector("#id"); ... xDraft = el.value
  const assignRe = new RegExp(
    `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:document\\.)?${directQuery(id)}`,
    "g"
  );
  for (const m of main.matchAll(assignRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 320);
    if (
      new RegExp(`\\b[\\w$.]*Draft\\s*=\\s*${esc(m[1])}\\.value\\b`).test(rest)
    ) {
      return true;
    }
  }
  return false;
}

for (const [id, checkbox] of draftInputs) {
  if (!hasInputListener(id, checkbox) && !hasDomReadback(id)) {
    errors.push(`#${id} is bound to a Draft but has no input listener and no DOM readback on save`);
  }
}
if (!hasInputListener("modal-group-name-input")) errors.push("#modal-group-name-input needs an input listener");
if (!hasDomReadback("modal-group-name-input")) errors.push("#modal-group-name-input needs DOM readback on save");
if (
  !new RegExp(
    `${directQuery("modal-group-name-input")}\\s*\\??\\.addEventListener\\(\\s*"keydown"[\\s\\S]{0,400}?"Enter"`
  ).test(main)
) {
  errors.push("#modal-group-name-input needs Enter-to-save");
}
if (!(pkg.scripts?.build ?? "").includes("check-modal-draft-inputs.mjs")) {
  errors.push("package.json build chain must run check-modal-draft-inputs.mjs");
}
if (errors.length) {
  console.error("modal draft input check failed:");
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}
console.log(`modal draft input check passed (${draftInputs.size} draft inputs)`);
