#!/usr/bin/env node
// Guard: every modal input/textarea bound to a *Draft field must have
// an "input" listener updating the draft, or a DOM readback on save.
// History: #modal-group-name-input lost its listener in a slimming
// pass, so group rename/create silently saved the stale draft.
// Wired into `npm run build`.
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

function hasInputListener(id, checkbox = false) {
  let idx = 0;
  while (true) {
    idx = main.indexOf(`#${id}`, idx);
    if (idx < 0) return false;
    const re = checkbox ? /addEventListener\(\s*"(input|change)"/ : /addEventListener\(\s*"input"/;
    if (re.test(main.slice(idx, idx + 900))) return true;
    idx += id.length + 1;
  }
}
function hasDomReadback(id) {
  let idx = 0;
  while (true) {
    idx = main.indexOf(`#${id}`, idx);
    if (idx < 0) return false;
    const window = main.slice(Math.max(0, idx - 120), idx + 320);
    if (/Draft\s*=/.test(window) && /\.value\b/.test(window)) return true;
    idx += id.length + 1;
  }
}
for (const [id, checkbox] of draftInputs) {
  if (!hasInputListener(id, checkbox) && !hasDomReadback(id)) {
    errors.push(`#${id} is bound to a Draft but has no input listener and no DOM readback on save`);
  }
}
if (!hasInputListener("modal-group-name-input")) errors.push("#modal-group-name-input needs an input listener");
if (!hasDomReadback("modal-group-name-input")) errors.push("#modal-group-name-input needs DOM readback on save");
if (!/modal-group-name-input[\s\S]{0,500}addEventListener\(\s*"keydown"[\s\S]{0,400}"Enter"/.test(main)) {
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
