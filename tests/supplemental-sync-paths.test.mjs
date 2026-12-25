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
});

test("subset export marks filtered group members end to end", () => {
  const bundle = read("src-tauri/src/sync_bundle.rs");
  assert.match(bundle, /filtered_group_members/);
  const cloud = read("src-tauri/src/session_manager/cloud_sync.rs");
  assert.match(cloud, /FilteredGroupMember \{/);
  assert.match(cloud, /subset_filtered/);
  assert.match(cloud, /external_is_local_host_display_copy/);
});
