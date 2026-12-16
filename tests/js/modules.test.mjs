// SPDX-License-Identifier: MIT
// Module layout rules for static/js, checked on the import statements:
// shared/ never imports from features/, and a feature imports another feature only
// through that feature's entry file, features/NAME/NAME.js.
// Every failure reads "file:line — what is wrong — what to do".
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../../static/js/", import.meta.url);
const files = readdirSync(root, { recursive: true }).map(f => f.replaceAll("\\", "/"))
  .filter(f => f.endsWith(".js")).sort();

// Every static or dynamic import with a string specifier, resolved to a path under static/js.
function importsOf(file) {
  const text = readFileSync(new URL(file, root), "utf8");
  const found = [];
  for (const m of text.matchAll(/\bimport\s*(?:[\w$*{}\s,]*?\bfrom\s*)?\(?\s*(["'])([^"']+)\1/g)) {
    const target = new URL(m[2], new URL(file, root)).href;
    found.push({
      at: `static/js/${file}:${text.slice(0, m.index).split("\n").length}`,
      specifier: m[2],
      path: target.startsWith(root.href) ? target.slice(root.href.length) : null,
    });
  }
  return found;
}

const featureOf = path => path?.match(/^features\/([^/]+)\//)?.[1] ?? null;
const isEntry = path => /^features\/([^/]+)\/\1\.js$/.test(path);

function report(errors, title) {
  assert.equal(errors.length, 0, `${title}\n${errors.map(e => "  " + e).join("\n")}`);
}

test("the module scan finds the shared and feature modules", () => {
  assert.ok(files.some(f => f.startsWith("shared/")), "no file under static/js/shared");
  assert.ok(files.some(f => isEntry(f)), "no feature entry file under static/js/features");
});

test("shared modules never import from features", () => {
  const errors = [];
  for (const file of files.filter(f => f.startsWith("shared/")))
    for (const { at, specifier, path } of importsOf(file))
      if (path?.startsWith("features/"))
        errors.push(`${at} — shared code imports "${specifier}" from a feature — move what both need into shared/, or let main.js pass it in`);
  report(errors, "Shared modules that depend on a feature:");
});

test("a feature imports another feature only through its entry file", () => {
  const errors = [];
  for (const file of files) {
    const own = featureOf(file);
    if (!own) continue;
    for (const { at, specifier, path } of importsOf(file)) {
      const other = featureOf(path);
      if (other && other !== own && !isEntry(path))
        errors.push(`${at} — imports "${specifier}", a private file of the ${other} feature — import from features/${other}/${other}.js, and export what is needed there`);
    }
  }
  report(errors, "Imports that reach into another feature:");
});
