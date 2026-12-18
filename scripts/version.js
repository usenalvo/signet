// One version number, everywhere it appears.
//   node scripts/version.js check 1.2.0   fail unless every file says 1.2.0 (used by CI)
//   node scripts/version.js set 1.2.0     write 1.2.0 everywhere and bump the mobile build numbers
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const [mode, version] = process.argv.slice(2);
if (!['check', 'set'].includes(mode) || !/^\d+\.\d+\.\d+$/.test(version ?? '')) {
  console.error('Usage: node scripts/version.js <check|set> X.Y.Z');
  process.exit(2);
}

const V = '(\\d+\\.\\d+\\.\\d+)';
const FILES = [
  ['package.json', new RegExp(`("version": ")${V}(")`)],
  ['package-lock.json', new RegExp(`("version": ")${V}(")`), 2], // top level and packages[""]
  ['desktop/tauri.conf.json', new RegExp(`("version": ")${V}(")`)],
  ['desktop/Cargo.toml', new RegExp(`(^version = ")${V}(")`, 'm')],
  ['desktop/Cargo.lock', new RegExp(`(name = "signet-desktop"\\r?\\nversion = ")${V}(")`)],
  ['extension/manifest.json', new RegExp(`("version": ")${V}(")`)],
  ['android/app/build.gradle.kts', new RegExp(`(versionName = ")${V}(")`)],
  ['ios/project.yml', new RegExp(`(MARKETING_VERSION: ")${V}(")`)],
  ['web/js/app.js', new RegExp(`(const VERSION = ')${V}(')`)],
  ['web/sw.js', new RegExp(`(const VERSION = 'signet-v)${V}(')`)],
];
// Mobile stores require a build number that only goes up.
const BUILD_NUMBERS = [
  ['android/app/build.gradle.kts', /(versionCode = )(\d+)()/],
  ['ios/project.yml', /(CURRENT_PROJECT_VERSION: ")(\d+)(")/],
];

const read = (f) => readFileSync(new URL(f, root), 'utf8');
let bad = 0;

for (const [file, re, count = 1] of FILES) {
  let text = read(file);
  const global = new RegExp(re.source, re.flags + 'g');
  let seen = 0;
  if (mode === 'check') {
    for (const m of text.matchAll(global)) {
      if (seen++ >= count) break;
      if (m[2] !== version) {
        console.error(`${file}: ${m[2]} (expected ${version})`);
        bad++;
      }
    }
  } else {
    text = text.replace(global, (all, a, v, b) => (seen++ < count ? a + version + b : all));
    writeFileSync(new URL(file, root), text);
  }
  if (seen < count) {
    console.error(`${file}: version not found`);
    bad++;
  }
}

if (mode === 'set') {
  // README download links and the lines around them.
  const readme = read('README.md').replace(/^.*(releases\/|Direct links for).*$/gm, (line) => line.replace(/\d+\.\d+\.\d+/g, version));
  writeFileSync(new URL('README.md', root), readme);
  for (const [file, re] of BUILD_NUMBERS) {
    writeFileSync(new URL(file, root), read(file).replace(re, (_, a, n, b) => `${a}${Number(n) + 1}${b}`));
  }
}

if (bad) {
  console.error(`\nFix with: node scripts/version.js set ${version}`);
  process.exit(1);
}
console.log(mode === 'check' ? `Every file is at ${version}.` : `Set every file to ${version}.`);
