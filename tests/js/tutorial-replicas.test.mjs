// SPDX-License-Identifier: MIT
// The tutorial's illustrations are hand-written copies of parts of the interface.
// Their look and their control texts follow the product because they use its
// classes and its translation keys; their markup does not. This test fails when
// a copy uses a class or a key the product itself no longer uses, which means
// the product's markup changed and the copy in templates/index.html must follow.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const index = readFileSync(new URL("../../templates/index.html", import.meta.url), "utf8");
const start = index.indexOf('id="panel-tutorial"');
assert.ok(start > 0, "templates/index.html has no #panel-tutorial");
// The panel ends where the next top-level panel or the main area ends.
const sectionStart = index.lastIndexOf("<", start);
const tag = index.slice(sectionStart + 1).match(/^[a-z]+/)[0];
const end = (() => {
  let depth = 0;
  const pattern = new RegExp(`<(/?)${tag}\\b`, "g");
  pattern.lastIndex = sectionStart;
  for (let match; (match = pattern.exec(index));) {
    depth += match[1] ? -1 : 1;
    if (depth === 0) return index.indexOf(">", match.index) + 1;
  }
  throw new Error("#panel-tutorial is not closed");
})();
const tutorial = index.slice(sectionStart, end);
const figures = tutorial.match(/<figure\b[\s\S]*?<\/figure>/g) || [];

function scripts(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const url = new URL(entry.name + (entry.isDirectory() ? "/" : ""), directory);
    if (entry.isDirectory()) return entry.name === "tutorial" ? [] : scripts(url);
    return entry.name.endsWith(".js") ? [readFileSync(url, "utf8")] : [];
  });
}
// Everything the product itself is made of, without the tutorial.
const product = [index.slice(0, sectionStart), index.slice(end), ...scripts(new URL("../../static/js/", import.meta.url))].join("\n");
const uses = name => new RegExp(`(?<![\\w-])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(product);

const attribute = (markup, name) => Array.from(markup.matchAll(new RegExp(`\\b${name}="([^"]*)"`, "g")), match => match[1]);

test("the tutorial has its ten illustrations", () => {
  assert.equal(figures.length, 10);
});

test("every product class in a tutorial illustration is still used by the product", () => {
  const classes = new Set(figures.flatMap(figure => attribute(figure, "class").flatMap(value => value.split(/\s+/).filter(Boolean))));
  const gone = [...classes].filter(name => !name.startsWith("tutorial") && !uses(name)).sort();
  assert.deepEqual(gone, [], `templates/index.html — the tutorial illustrations use classes the product no longer uses (${gone.join(", ")}) — ` +
    "update the illustration to the product's current markup");
});

test("every product text in a tutorial illustration is still a text of the product", () => {
  const keys = new Set(figures.flatMap(figure => ["data-i18n", "data-shell-i18n", "data-i18n-aria-label", "data-i18n-placeholder"].flatMap(name => attribute(figure, name))));
  const gone = [...keys].filter(key => !key.startsWith("tutorial") && !uses(key)).sort();
  assert.deepEqual(gone, [], `templates/index.html — the tutorial illustrations use text keys the product no longer uses (${gone.join(", ")}) — ` +
    "use the key of the control the illustration shows");
});
