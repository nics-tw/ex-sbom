// SPDX-License-Identifier: MIT
// Loads the front-end modules under static/js for the unit tests.
//
// The tests run the code in a node:vm sandbox with a stub document, so that every case
// gets fresh module state and its own fake globals. node:vm runs ES modules only behind a
// command-line flag, so this helper follows the imports from static/js/main.js the way the
// browser does (dependencies first, each module once), checks that every imported name is
// exported by the file it names, and joins the files into one strict-mode script without
// the import lines and the export keywords. It reads only the module syntax the front end
// uses: one-line `import { a, b } from "./file.js";` and `export` in front of a const,
// function or class declaration.
import { readFileSync } from "node:fs";

const root = new URL("../../static/js/", import.meta.url);
const IMPORT = /^import \{ ([\w$]+(?:, [\w$]+)*) \} from "(\.{1,2}\/[\w./-]+\.js)";$/;
const EXPORT = /^(\s*)export (?=(?:const|function|class) ([\w$]+))/;

export function moduleScript(entry = "main.js") {
  const files = new Map();
  const order = [];
  const visit = (url, from) => {
    if (files.has(url.href)) return;
    const file = { name: "static/js/" + url.href.slice(root.href.length), exports: new Set(), imports: [], lines: [] };
    files.set(url.href, file);
    let text;
    try {
      text = readFileSync(url, "utf8");
    } catch {
      throw new Error(`${from} — imports ${file.name}, which does not exist — fix the path`);
    }
    text.split("\n").forEach((line, i) => {
      const where = `${file.name}:${i + 1}`;
      const imported = line.match(IMPORT);
      const exported = line.match(EXPORT);
      if (imported) {
        file.imports.push({ where, names: imported[1].split(", "), url: new URL(imported[2], url) });
        file.lines.push("");
      } else if (exported) {
        file.exports.add(exported[2]);
        file.lines.push(line.replace(EXPORT, "$1"));
      } else if (/^\s*(import|export)\b/.test(line)) {
        throw new Error(`${where} — module syntax the test loader does not read — write imports on one line as \`import { a, b } from "./file.js";\` and put export in front of a const, function or class declaration`);
      } else {
        file.lines.push(line);
      }
    });
    for (const dependency of file.imports) visit(dependency.url, dependency.where);
    order.push(file);
  };
  visit(new URL(entry, root), "tests/js/load-modules.mjs");

  for (const file of order) {
    for (const { where, names, url } of file.imports) {
      const target = files.get(url.href);
      for (const name of names) {
        if (!target.exports.has(name)) throw new Error(`${where} — imports "${name}", which ${target.name} does not export — export it there or fix the import`);
      }
    }
  }
  return ['"use strict";', ...order.map(file => file.lines.join("\n"))].join("\n");
}
