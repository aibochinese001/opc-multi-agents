#!/usr/bin/env node
// Guard: every editable control bound to draft/modal state must have
// an "input"/"change" listener updating that state, or a DOM
// readback on save. History: #modal-group-name-input lost its
// listener in a slimming pass, so group rename/create silently
// saved the stale draft. Wired into `npm run build`.
//
// Coverage (expanded): <input>, <textarea> AND <select>; bindings
// via *Draft/*draft fields, modal.*, aModal.* and currentModal.*
// in value/checked/selected/textarea content; controls identified
// by static id, data-* attribute, or class when they have no id.
//
// Matching is precise, not window-based: a listener only counts
// when it is chained directly on the querySelector("sel") call, on
// the variable that call was assigned to, on the forEach element of
// a querySelectorAll("...sel...") list, or in a delegated handler
// that closest()/matches() the exact selector. A readback only
// counts when the exact selector's .value/.checked is read. An
// unrelated addEventListener or Draft assignment nearby must not
// satisfy the guard.
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : join(dirname(fileURLToPath(import.meta.url)), "..");
const main = readFileSync(join(repoRoot, "src/main.ts"), "utf8");
const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8"));
const errors = [];

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// --- Extract editable controls, respecting ${...} nesting and
// quoted attribute values (a ">" inside an expression or string
// must not end the tag).
function extractControls(source) {
  const controls = [];
  const openRe = /<(input|textarea|select)(?=[\s>])/g;
  let m;
  while ((m = openRe.exec(source)) !== null) {
    const kind = m[1];
    let i = m.index + m[0].length;
    let braceDepth = 0;
    let quote = null;
    let tagEnd = -1;
    for (; i < source.length; i++) {
      const ch = source[i];
      const prev = source[i - 1];
      if (quote) {
        if (ch === quote && prev !== "\\") quote = null;
        continue;
      }
      if (braceDepth > 0) {
        if (ch === '"' || ch === "'" || ch === "`") quote = ch;
        else if (ch === "{") braceDepth++;
        else if (ch === "}") braceDepth--;
        continue;
      }
      if (ch === "$" && source[i + 1] === "{") {
        braceDepth = 1;
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
      if (ch === ">") {
        tagEnd = i;
        break;
      }
    }
    if (tagEnd < 0) continue;
    const tag = source.slice(m.index, tagEnd + 1);
    let inner = "";
    if (kind !== "input") {
      const close = source.indexOf(`</${kind}>`, tagEnd);
      if (close >= 0) inner = source.slice(tagEnd + 1, close);
    }
    controls.push({ kind, tag, inner });
    openRe.lastIndex = tagEnd + 1;
  }
  return controls;
}

function attr(tag, name) {
  const re = new RegExp(`\\b${esc(name)}\\s*=\\s*"`);
  const m = re.exec(tag);
  if (!m) return null;
  let i = m.index + m[0].length;
  let braceDepth = 0;
  const start = i;
  for (; i < tag.length; i++) {
    const ch = tag[i];
    if (braceDepth > 0) {
      if (ch === "{") braceDepth++;
      else if (ch === "}") braceDepth--;
      continue;
    }
    if (ch === "$" && tag[i + 1] === "{") {
      braceDepth = 1;
      i++;
      continue;
    }
    if (ch === '"') return tag.slice(start, i);
  }
  return tag.slice(start);
}

function isDraftBound(control) {
  const { kind, tag, inner } = control;
  const type = (attr(tag, "type") ?? "").toLowerCase();
  if (type === "hidden" || type === "file") return false;
  if (/\breadonly\b/.test(tag)) return false;
  // Binding surfaces only: value, checked/selected conditionals,
  // and textarea/select content. Placeholder/title/aria text that
  // merely mentions a draft must not count.
  const surfaces = [
    attr(tag, "value") ?? "",
    ...[...tag.matchAll(/\$\{[^}]*\?\s*"(?:checked|selected)"/g)].map((x) => x[0]),
    kind === "input" ? "" : inner,
  ].join("\n");
  return (
    /\b\w*[Dd]raft\b/.test(surfaces) ||
    /\b(?:modal|aModal|currentModal)\.\w+/.test(surfaces)
  );
}

function selectorFor(control) {
  const { tag } = control;
  const id = attr(tag, "id");
  if (id && !id.includes("${")) return `#${id}`;
  const dataAttr = [...tag.matchAll(/\b(data-[a-z0-9-]+)\s*=/g)].map((x) => x[1]);
  if (dataAttr.length) return `[${dataAttr[0]}]`;
  if (id) {
    // Dynamic id without a data hook: use its static prefix with an
    // attribute-prefix selector, which listeners can target.
    const prefix = id.split("${")[0];
    if (prefix) return `[id^="${prefix}"]`;
  }
  const cls = (attr(tag, "class") ?? "").split(/\s+/).filter((c) => c && !c.includes("${"));
  if (cls.length) return `.${cls[0]}`;
  return null;
}

const controls = extractControls(main).filter(isDraftBound);
const draftControls = new Map();
for (const control of controls) {
  const sel = selectorFor(control);
  if (!sel) {
    errors.push(`draft-bound <${control.kind}> has no id/data/class selector: ${control.tag.slice(0, 120)}`);
    continue;
  }
  const type = (attr(control.tag, "type") ?? "").toLowerCase();
  const changeLike =
    control.kind === "select" || ["checkbox", "radio", "range"].includes(type);
  const prev = draftControls.get(sel);
  // Same selector rendered in several branches: keep the strictest
  // event requirement (input) if any branch is text-like.
  draftControls.set(sel, prev === false || !changeLike ? false : true);
}
if (draftControls.size === 0) errors.push("no modal draft inputs found (parser broken?)");

// querySelector<...>( "sel" ) with sel as the whole selector.
const directQuery = (sel) =>
  `querySelector\\s*(?:<[^>]*>)?\\s*\\(\\s*"${esc(sel)}"\\s*\\)`;

function hasListener(sel, changeLike = false) {
  const events = changeLike ? "(?:input|change)" : "input";
  // 1. Direct chain.
  if (
    new RegExp(`${directQuery(sel)}\\s*\\??\\.addEventListener\\(\\s*"${events}"`).test(main)
  ) {
    return true;
  }
  // 2. Assigned variable, listener shortly after with no other
  //    querySelector rebinding the evidence in between.
  const assignRe = new RegExp(
    `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:document\\.)?${directQuery(sel)}`,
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
  // 3. List: querySelectorAll("...sel...").forEach((el) => { el.addEventListener(...)
  const listRe = new RegExp(
    `querySelectorAll\\s*(?:<[^>]*>)?\\s*\\(\\s*"[^"]*${esc(sel)}(?=[\\s,\\]"])\\s*[^"]*"\\s*\\)\\s*\\.forEach\\(\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\s*=>\\s*\\{`,
    "g"
  );
  for (const m of main.matchAll(listRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 480);
    if (new RegExp(`\\b${esc(m[1])}\\s*\\.addEventListener\\(\\s*"${events}"`).test(rest)) {
      return true;
    }
  }
  // 4. Delegated: addEventListener("input"|"change", ...) whose
  //    handler closest()/matches() the exact selector.
  const delegatedRe = new RegExp(
    `addEventListener\\(\\s*"${events}"[\\s\\S]{0,600}?(?:closest|matches)\\(\\s*"${esc(sel)}"\\s*\\)`,
    "g"
  );
  if (delegatedRe.test(main)) return true;
  return false;
}

function hasDomReadback(sel) {
  // Direct read of the exact selector's value/checked (assignment,
  // argument, or const declaration all count as save-time readback).
  if (
    new RegExp(`${directQuery(sel)}\\s*\\??\\.(?:value|checked)\\b`).test(main)
  ) {
    return true;
  }
  // Assigned variable read back within a short window.
  const assignRe = new RegExp(
    `(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:document\\.)?${directQuery(sel)}`,
    "g"
  );
  for (const m of main.matchAll(assignRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 480);
    if (new RegExp(`\\b${esc(m[1])}\\s*\\??\\.(?:value|checked)\\b`).test(rest)) {
      return true;
    }
  }
  // List readback: querySelectorAll("...sel...").forEach((el) => ... el.value/checked
  const listRe = new RegExp(
    `querySelectorAll\\s*(?:<[^>]*>)?\\s*\\(\\s*"[^"]*${esc(sel)}(?=[\\s,\\]"])\\s*[^"]*"\\s*\\)\\s*\\.forEach\\(\\s*\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\s*=>\\s*\\{`,
    "g"
  );
  for (const m of main.matchAll(listRe)) {
    const rest = main.slice(m.index + m[0].length, m.index + m[0].length + 640);
    if (new RegExp(`\\b${esc(m[1])}\\s*\\.(?:value|checked|dataset)\\b`).test(rest)) {
      return true;
    }
  }
  return false;
}

for (const [sel, changeLike] of draftControls) {
  if (!hasListener(sel, changeLike) && !hasDomReadback(sel)) {
    errors.push(`${sel} is bound to draft/modal state but has no input/change listener and no DOM readback on save`);
  }
}
if (!hasListener("#modal-group-name-input")) errors.push("#modal-group-name-input needs an input listener");
if (!hasDomReadback("#modal-group-name-input")) errors.push("#modal-group-name-input needs DOM readback on save");
if (
  !new RegExp(
    `${directQuery("#modal-group-name-input")}\\s*\\??\\.addEventListener\\(\\s*"keydown"[\\s\\S]{0,400}?"Enter"`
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
console.log(`modal draft input check passed (${draftControls.size} draft controls)`);
