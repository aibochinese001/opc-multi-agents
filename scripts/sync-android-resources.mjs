import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";

const source = new URL("../src-tauri/icons/android/", import.meta.url);
const destination = new URL("../src-tauri/gen/android/app/src/main/res/", import.meta.url);
const configPath = new URL("../src-tauri/tauri.conf.json", import.meta.url);
const { productName } = JSON.parse(readFileSync(configPath, "utf8"));
const zhAppLabel = (productName || "智能组织引擎").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const enAppLabel = "Smart Organization Engine";

cpSync(source, destination, { recursive: true });

const stringsPath = new URL("values/strings.xml", destination);
const strings = readFileSync(stringsPath, "utf8");
const replaceLabels = (xml, label) =>
  xml.replace(
    /(<string name="(?:app_name|main_activity_title)">)[^<]*(<\/string>)/g,
    (_match, openingTag, closingTag) => `${openingTag}"${label}"${closingTag}`,
  );

const defaultStrings = replaceLabels(strings, enAppLabel);
if (defaultStrings !== strings) {
  writeFileSync(stringsPath, defaultStrings);
}

const zhDir = new URL("values-zh/", destination);
mkdirSync(zhDir, { recursive: true });
const zhStringsPath = new URL("strings.xml", zhDir);
writeFileSync(zhStringsPath, replaceLabels(strings, zhAppLabel));

// The generated MainActivity manifest (src-tauri/gen, not in git)
// declares configChanges without fontScale|density|locale, so a
// system font-size / display-density / language change recreates
// the activity (and with it the whole WebView stage) for no reason.
// This script runs as the Android beforeBuild/beforeDev command,
// after `tauri android init` has generated the manifest; append
// the missing tokens idempotently. The plugin's own activities
// declare the same set in their manifest.
const manifestPath = new URL(
  "../src-tauri/gen/android/app/src/main/AndroidManifest.xml",
  import.meta.url,
);
if (existsSync(manifestPath)) {
  const manifest = readFileSync(manifestPath, "utf8");
  const patched = manifest.replace(
    /android:configChanges="([^"]*)"/g,
    (match, value) => {
      const tokens = value.split("|").filter(Boolean);
      for (const token of ["fontScale", "density", "locale"]) {
        if (!tokens.includes(token)) tokens.push(token);
      }
      return `android:configChanges="${tokens.join("|")}"`;
    },
  );
  if (patched !== manifest) {
    writeFileSync(manifestPath, patched);
  }
}
