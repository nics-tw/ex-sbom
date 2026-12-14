// SPDX-License-Identifier: MIT
// String table checks for static/js/shared/i18n.js: every key exists in both
// languages, every key is used by a script or the main template, and every key a
// script or the template asks for exists. Zero dependencies.
// Every failure reads "file:line — what is wrong — what to do".
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../../", import.meta.url);
const read = path => readFileSync(new URL(path, root), "utf8");
const I18N = "static/js/shared/i18n.js";
const lineAt = (text, index) => text.slice(0, index).split("\n").length;

// Keys that no literal names because the code builds them from data. Each entry
// says where and why; the test fails when an entry is no longer needed.
const DYNAMIC_KEYS = {
  severityCritical: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
  severityHigh: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
  severityMedium: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
  severityLow: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
  severityNone: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
  severityUnknown: 't("severity" + level) in component-details.js, diff-table.js and import-dialog.js (level from _severityFromCvss)',
};

// ── The two tables, parsed from the source (keys with their line numbers) ──────
const source = read(I18N);
function table(lang) {
  const start = source.search(new RegExp(`\\n\\s*${lang}: \\{\\n`));
  assert.ok(start >= 0, `${I18N} — no "${lang}: {" table found — keep one object per language inside i18n.data`);
  const keys = new Map();
  let depth = 0;
  let i = source.indexOf("{", start);
  const lines = [];
  for (let j = i; j < source.length; j++) {
    const c = source[j];
    if (c === "{") depth++;
    else if (c === "}" && --depth === 0) { i = j; break; }
  }
  const body = source.slice(source.indexOf("{", start), i);
  const offset = source.indexOf("{", start);
  for (const m of body.matchAll(/^\s+([A-Za-z_$][\w$]*)\s*:/gm)) {
    const line = lineAt(source, offset + m.index + m[0].indexOf(m[1]));
    if (keys.has(m[1])) lines.push(`${I18N}:${line} — key "${m[1]}" is defined twice in the ${lang} table (first at line ${keys.get(m[1])}) — keep one`);
    else keys.set(m[1], line);
  }
  return { keys, duplicates: lines };
}
const en = table("en");
const zh = table("zh");

// ── Where strings are used ─────────────────────────────────────────────────────
const scripts = readdirSync(new URL("static/js/", root), { recursive: true }).map(f => f.replaceAll("\\", "/"))
  .filter(f => f.endsWith(".js") && `static/js/${f}` !== I18N).sort()
  .map(f => ({ path: `static/js/${f}`, text: read(`static/js/${f}`) }));
// The tutorial page has its own string table inline; only the main page uses i18n.js.
const templates = ["templates/index.html"].map(path => ({ path, text: read(path) }));
const sources = [...scripts, ...templates];

// Keys asked for by name: t("…"), i18n.t("…"), localizeText(el, "…"), data-i18n*="…".
const REQUESTS = [
  /\bt\(\s*(["'`])([A-Za-z_$][\w$]*)\1/g,
  /\blocalizeText\(\s*[^,()]+,\s*(["'`])([A-Za-z_$][\w$]*)\1/g,
  /\bdata-i18n(?:-placeholder|-aria-label)?=(["'])([A-Za-z_$][\w$]*)\1/g,
];
function requestedKeys() {
  const found = [];
  for (const { path, text } of sources) {
    for (const re of REQUESTS) {
      for (const m of text.matchAll(re)) found.push({ key: m[2], at: `${path}:${lineAt(text, m.index)}` });
    }
  }
  return found;
}

// A key counts as used when any script or the template contains it as a whole
// quoted word (a t() call, localizeText, a data-i18n attribute, or a key handed
// to a helper such as _message(id, "key")).
const quoted = new Set();
for (const { text } of sources) {
  for (const m of text.matchAll(/(["'`])([A-Za-z_$][\w$]*)\1/g)) quoted.add(m[2]);
}

test("every string key exists in both languages", () => {
  const errors = [...en.duplicates, ...zh.duplicates];
  for (const [key, line] of en.keys) {
    if (!zh.keys.has(key)) errors.push(`${I18N}:${line} — key "${key}" is in the en table but not in zh — add the 正體中文 string (or delete the key if it is unused)`);
  }
  for (const [key, line] of zh.keys) {
    if (!en.keys.has(key)) errors.push(`${I18N}:${line} — key "${key}" is in the zh table but not in en — add the English string (or delete the key if it is unused)`);
  }
  assert.deepEqual(errors, []);
});

test("every string key is used somewhere", () => {
  const errors = [];
  for (const [key, line] of en.keys) {
    if (key in DYNAMIC_KEYS) continue;
    if (!quoted.has(key)) errors.push(`${I18N}:${line} — key "${key}" is not used by any script under static/js or by templates/index.html — delete it from both tables, or list it in DYNAMIC_KEYS in tests/js/i18n.test.mjs with the code that builds it`);
  }
  for (const key of Object.keys(DYNAMIC_KEYS)) {
    if (!en.keys.has(key)) errors.push(`tests/js/i18n.test.mjs — DYNAMIC_KEYS lists "${key}", which ${I18N} no longer defines — delete the entry`);
    else if (quoted.has(key)) errors.push(`tests/js/i18n.test.mjs — DYNAMIC_KEYS lists "${key}", which is now named literally — delete the entry`);
  }
  assert.deepEqual(errors, []);
});

test("every key a script or the template asks for exists", () => {
  const errors = [];
  for (const { key, at } of requestedKeys()) {
    if (!en.keys.has(key) || !zh.keys.has(key)) {
      errors.push(`${at} — asks for the string "${key}", which ${I18N} does not define in ${!en.keys.has(key) && !zh.keys.has(key) ? "either language" : (en.keys.has(key) ? "zh" : "en")} — add it to both tables or fix the key`);
    }
  }
  assert.deepEqual(errors, []);
});
