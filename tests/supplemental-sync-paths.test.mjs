import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");

test("cue sync cookie swap stops old listener before write and restarts after refresh", () => {
  const src = read("src-tauri/src/session_manager/cloud_sync.rs");
  const stop = src.indexOf("Cue session replacement: stop the old session");
  const write = src.indexOf("write_imported_cookies_to_store", stop);
  assert.ok(stop > 0 && write > stop, "stop precedes synced cookie write");
  assert.match(src, /restart_cue_realtime_listener\(app, &key\.uuid\)/);
  const manual = read("src-tauri/src/session_manager/accounts_proxy.rs");
  assert.match(manual, /Old session listener must not survive the cookie swap/);
  // Topic-switch role selection stamps the Cue LWW clock via
  // the shared helper, never a bare active-uid write.
  const direct = read("src-tauri/src/session_manager/direct_chat.rs");
  assert.match(direct, /apply_cue_topic_selection\(acc, agent_uid, now_ms\(\)\)/);
  assert.doesNotMatch(direct, /acc\.active_cue_agent_uid = Some\(agent_uid\)/);
});

test("hark normalize wired into protocol read, sync export/write, import and copy", () => {
  const direct = read("src-tauri/src/session_manager/direct_chat.rs");
  assert.match(direct, /read_multi_host_cookie_header\(app, key, spec\.cookie_hosts\(\)\)/);
  const cloud = read("src-tauri/src/session_manager/cloud_sync.rs");
  assert.ok((cloud.match(/normalize_hark_cookie_specs/g) ?? []).length >= 2);
  const accounts = read("src-tauri/src/session_manager/accounts_proxy.rs");
  assert.ok((accounts.match(/normalize_hark_cookie_specs/g) ?? []).length >= 3);
});

test("android export duplicate non-google cookies are later-wins at end position", () => {
  const kt = read(
    "src-tauri/plugins/account-session/android/src/main/java/com/ldjx/accountmanager/AccountSessionPlugin.kt",
  );
  assert.match(kt, /LinkedHashMap<String, JSObject>/);
  assert.match(kt, /exportedByKey\.remove\(dedupKey\)/);
  assert.match(kt, /isGoogleAuth && exportedByKey\.containsKey/);
});

test("ios live cookie read is authoritative over legacy vault fallback", () => {
  const plugin = read(
    "src-tauri/plugins/account-session/ios/Sources/AccountSessionPlugin.swift",
  );
  assert.match(plugin, /replaceCookies\(uuid: normUuid, cookies: liveCookies\)/);
  assert.doesNotMatch(plugin, /mergeCookies\(/);
  const controller = read(
    "src-tauri/plugins/account-session/ios/Sources/AccountWebViewController.swift",
  );
  assert.match(controller, /func replaceCookies\(uuid: String, cookies: \[HTTPCookie\]\)/);
  // No merge-save path remains: live saves replace the vault
  // whole, empty set included, so logout cannot resurrect.
  assert.doesNotMatch(controller, /func saveCookies\(/);
  assert.doesNotMatch(controller, /\.saveCookies\(/);
  assert.match(controller, /replaceCookies\(uuid: uuid, cookies: cookies\)/);
  // iOS17 open never seeds from the vault on an empty live
  // store; it mirrors the live set (empty clears the vault).
  assert.doesNotMatch(controller, /existing\.isEmpty \? LegacyCookieVault/);
  assert.match(controller, /replaceCookies\(uuid: uuid, cookies: existing\)/);
  // The only vault seed left is pre-iOS17, where the
  // nonPersistent store makes the vault the persistence layer.
  assert.equal((controller.match(/\.loadCookies\(/g) ?? []).length, 1);
  assert.match(
    controller,
    /let savedCookies = LegacyCookieVault\.shared\.loadCookies\(uuid: spec\.uuid\)/,
  );
});

test("subset export marks filtered group members end to end", () => {
  const bundle = read("src-tauri/src/sync_bundle.rs");
  assert.match(bundle, /filtered_group_members/);
  const cloud = read("src-tauri/src/session_manager/cloud_sync.rs");
  assert.match(cloud, /FilteredGroupMember \{/);
  assert.match(cloud, /subset_filtered/);
  assert.match(cloud, /external_is_local_host_display_copy/);
});
