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
