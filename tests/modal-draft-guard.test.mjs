import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;

test("modal draft guard passes on repo", () => {
  const out = execFileSync("node", ["scripts/check-modal-draft-inputs.mjs"], {
    cwd: root,
    encoding: "utf8",
  });
  assert.match(out, /passed/);
});

test("modal draft guard fails when group name listener is removed", () => {
  const dir = mkdtempSync(join(tmpdir(), "modal-guard-"));
  mkdirSync(join(dir, "src"));
  const main = readFileSync(join(root, "src/main.ts"), "utf8")
    .replaceAll('querySelector<HTMLInputElement>("#modal-group-name-input")', 'querySelector<HTMLInputElement>("#nope")');
  writeFileSync(join(dir, "src/main.ts"), main);
  cpSync(join(root, "package.json"), join(dir, "package.json"));
  assert.throws(
    () =>
      execFileSync("node", [join(root, "scripts/check-modal-draft-inputs.mjs"), dir], {
        encoding: "utf8",
        stdio: "pipe",
      }),
    /modal draft input check failed/
  );
});

test("group name input has listener, readback and Enter", () => {
  const main = readFileSync(join(root, "src/main.ts"), "utf8");
  assert.match(main, /#modal-group-name-input"\)\?\.addEventListener\("input"/);
  assert.match(main, /groupNameInput\) currentModal\.nameDraft = groupNameInput\.value/);
  assert.match(main, /#modal-group-name-input"\)\?\.addEventListener\("keydown"/);
});

test("brain modal fetches full record and tracks dirty baseline", () => {
  const main = readFileSync(join(root, "src/main.ts"), "utf8");
  const open = main.slice(main.indexOf("async function openBrainModal"));
  assert.match(open.slice(0, 1200), /get_external_agent/);
  assert.match(main, /brainDraftKey\(m\) !== \(m\.baselineDraft/);
  assert.match(main, /targetModal\.baselineDraft = brainDraftKey\(targetModal\)/);
});

test("memberNeedsAuthNow: latest message only, authenticated never warns", () => {
  const main = readFileSync(join(root, "src/main.ts"), "utf8");
  const start = main.indexOf("function latestAssistantMsgForMember");
  const end = main.indexOf("function groupHasNeedsAuth", start);
  const src = main
    .slice(start, end)
    .replace(/: GroupChatRecord/g, "")
    .replace(/: AccountKey/g, "")
    .replace(/\): GroupChatMessage \| undefined/g, ")")
    .replace(/acc: \{ authState\?: string \} \| null \| undefined/g, "acc")
    .replace(/\): boolean/g, ")");
  const fn = new Function(
    "sameAccountKey",
    `${src}; return memberNeedsAuthNow;`
  )((a, b) => a.providerId === b.providerId && a.uuid === b.uuid);
  const member = { providerId: "muse", uuid: "u1" };
  const msg = (status) => ({ status, sender: member });
  // Old needs_auth followed by done: no warning.
  assert.equal(fn({ messages: [msg("needs_auth"), msg("done")] }, member, { authState: "unknown" }), false);
  // Latest is needs_auth and not authenticated: warn.
  assert.equal(fn({ messages: [msg("done"), msg("needs_auth")] }, member, { authState: "unknown" }), true);
  // Authenticated green never warns.
  assert.equal(fn({ messages: [msg("needs_auth")] }, member, { authState: "authenticated" }), false);
});

test("modal draft guard rejects nearby-but-unbound listener/readback", () => {
  // A click listener on the draft input plus an unrelated input
  // listener / Draft assignment nearby satisfied the old window-based
  // guard. Precise matching must still fail for #x-name-input, while
  // the correctly bound group-name input passes its checks.
  const dir = mkdtempSync(join(tmpdir(), "modal-guard-fp-"));
  mkdirSync(join(dir, "src"));
  const fixture = `
    const html = \`
      <input id="modal-group-name-input" value="\${m.nameDraft}" />
      <input id="x-name-input" value="\${m.xNameDraft}" />
    \`;
    document.querySelector("#modal-group-name-input")?.addEventListener("input", (ev) => {
      modal.nameDraft = ev.currentTarget.value;
    });
    document.querySelector("#modal-group-name-input")?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") save();
    });
    const groupNameInput = document.querySelector("#modal-group-name-input");
    if (groupNameInput) currentModal.nameDraft = groupNameInput.value;
    document.querySelector("#x-name-input")?.addEventListener("click", () => {});
    document.querySelector("#other")?.addEventListener("input", (ev) => {
      modal.otherDraft = ev.currentTarget.value;
    });
    const xEl = document.querySelector("#x-name-input");
    modal.otherDraft = otherEl.value;
  `;
  writeFileSync(join(dir, "src/main.ts"), fixture);
  cpSync(join(root, "package.json"), join(dir, "package.json"));
  let out = "";
  try {
    execFileSync("node", [join(root, "scripts/check-modal-draft-inputs.mjs"), dir], {
      encoding: "utf8",
      stdio: "pipe",
    });
    assert.fail("guard must reject the unbound draft input");
  } catch (err) {
    out = String(err.stderr ?? "") + String(err.stdout ?? "");
  }
  assert.match(out, /#x-name-input is bound to draft\/modal state/);
  assert.doesNotMatch(out, /#modal-group-name-input needs/);
});

test("brain pick switch is sequence-guarded with rollback and no save while loading", () => {
  const main = readFileSync(join(root, "src/main.ts"), "utf8");
  const start = main.indexOf('"#brain-local-pick-select"');
  const handler = main.slice(start, start + 3200);
  // Sequence token: only the latest pick may apply its readback.
  assert.match(handler, /const seq = \(cur\.brainPickSeq \?\? 0\) \+ 1/);
  assert.match(handler, /cur\.brainPickSeq !== seq\) return/);
  // Loading flag set before the await, save disabled while loading.
  assert.match(handler, /cur\.brainPickLoading = true/);
  assert.match(main, /id="brain-save-btn"[^>]*brainPickLoading \? "disabled"/);
  assert.match(
    main,
    /#brain-save-btn"\)\?\.addEventListener\("click"[\s\S]{0,400}cur\.brainPickLoading\) return/
  );
  // Failure rolls back to the last loaded member, drafts untouched.
  assert.match(handler, /cur\.localBrainIdDraft = prevId/);
  assert.match(handler, /cur\.brainLoadedIdDraft \?\? cur\.localBrainIdDraft/);
  // Id mismatch is a failure, not an apply.
  assert.match(handler, /found && found\.id === picked/);
  // Baseline fields update on successful switch.
  assert.match(handler, /updateBrainBaselineAfterPick\(cur\)/);
  assert.match(main, /function updateBrainBaselineAfterPick/);
});


test("modal draft guard covers select, modal.* fields and data-selector delegation", () => {
  const dir = mkdtempSync(join(tmpdir(), "modal-guard-wide-"));
  mkdirSync(join(dir, "src"));
  const fixture = `
    const html = \`
      <input id="modal-group-name-input" value="\${m.nameDraft}" />
      <select id="mode-select"><option value="a" \${m.modeDraft === "a" ? "selected" : ""}>A</option></select>
      <input id="totp-input" value="\${escapeHtml(modal.totpCode ?? "")}" />
      <input type="checkbox" data-sync-toggle="1" \${modal.relayEnabled ? "checked" : ""} />
      <textarea id="note-input">\${m.noteDraft}</textarea>
    \`;
    document.querySelector("#modal-group-name-input")?.addEventListener("input", (ev) => {
      modal.nameDraft = ev.currentTarget.value;
    });
    document.querySelector("#modal-group-name-input")?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") save();
    });
    const groupNameInput = document.querySelector("#modal-group-name-input");
    if (groupNameInput) currentModal.nameDraft = groupNameInput.value;
    document.querySelector("#mode-select")?.addEventListener("change", (ev) => {
      modal.modeDraft = ev.currentTarget.value;
    });
    document.querySelector("#totp-input")?.addEventListener("input", (ev) => {
      modal.totpCode = ev.currentTarget.value;
    });
    document.addEventListener("change", (ev) => {
      const el = ev.target.closest("[data-sync-toggle]");
      if (el) modal.relayEnabled = el.checked;
    });
    const note = document.querySelector("#note-input")?.value ?? "";
  `;
  writeFileSync(join(dir, "src/main.ts"), fixture);
  cpSync(join(root, "package.json"), join(dir, "package.json"));
  const out = execFileSync("node", [join(root, "scripts/check-modal-draft-inputs.mjs"), dir], {
    encoding: "utf8",
  });
  assert.match(out, /passed \(5 draft controls\)/);
});

test("modal draft guard rejects unbound select and modal.* checkbox", () => {
  const dir = mkdtempSync(join(tmpdir(), "modal-guard-wide-fp-"));
  mkdirSync(join(dir, "src"));
  const fixture = `
    const html = \`
      <input id="modal-group-name-input" value="\${m.nameDraft}" />
      <select id="mode-select"><option value="a" \${m.modeDraft === "a" ? "selected" : ""}>A</option></select>
      <input id="relay-toggle" type="checkbox" \${modal.relayEnabled ? "checked" : ""} />
    \`;
    document.querySelector("#modal-group-name-input")?.addEventListener("input", (ev) => {
      modal.nameDraft = ev.currentTarget.value;
    });
    document.querySelector("#modal-group-name-input")?.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") save();
    });
    const groupNameInput = document.querySelector("#modal-group-name-input");
    if (groupNameInput) currentModal.nameDraft = groupNameInput.value;
    document.querySelector("#other-select")?.addEventListener("change", () => {});
    document.addEventListener("change", (ev) => {
      const el = ev.target.closest("[data-other-toggle]");
      if (el) modal.otherEnabled = el.checked;
    });
  `;
  writeFileSync(join(dir, "src/main.ts"), fixture);
  cpSync(join(root, "package.json"), join(dir, "package.json"));
  let out = "";
  try {
    execFileSync("node", [join(root, "scripts/check-modal-draft-inputs.mjs"), dir], {
      encoding: "utf8",
      stdio: "pipe",
    });
    assert.fail("guard must reject unbound select/checkbox");
  } catch (err) {
    out = String(err.stderr ?? "") + String(err.stdout ?? "");
  }
  assert.match(out, /#mode-select is bound to draft\/modal state/);
  assert.match(out, /#relay-toggle is bound to draft\/modal state/);
});
