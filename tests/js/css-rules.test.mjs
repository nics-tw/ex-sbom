// SPDX-License-Identifier: MIT
// Style rules for static/css, checked against the templates and scripts that use it:
// colours only from tokens, spacing on the scale, defined custom properties, classes
// that exist on both sides, the type scale (font sizes and their line heights) and linked
// stylesheets.
// Every failure reads "file:line — what is wrong — what to do".
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

// ── Allowlists ───────────────────────────────────────────────────────────────
// Spacing (margin*, padding*, gap, row-gap, column-gap) uses 0, auto, a percentage or
// var(--space-*) (4 8 12 16 20 24 32 40), also inside calc(). Any other raw value
// is listed below with its reason, so that any NEW raw value fails. An entry that no longer
// matches fails too.

// Raw values that are not layout spacing: sizes computed from other sizes, border
// compensation, optical alignment of icons, layout tokens and standard patterns.
const SPACING_ONE_OFF = [
  { file: "component-dialog.css", selector: ".component-dialog", value: "56px", why: "computed: dialog top offset, half of the 112px kept free by max-block-size" },
  { file: "component-dialog.css", selector: ".component-dialog-title", value: "6px", why: "computed: narrow screens, 24px line + 2 × 6 = 36px, the larger close button" },
  { file: "component-dialog.css", selector: ".remediation-label", value: "3px", why: "computed: 16px line + 2 × 3 = the 22px label height of the design" },
  { file: "component-dialog.css", selector: ".severity-critical::before", value: "1px", why: "optical: the rotated 8px diamond takes the 10px box of the other markers" },
  { file: "diff.css", selector: ".diff-group-header-static", value: "36px", why: "computed: lines up with titles that have a chevron, 16px padding + 12px chevron + 8px gap" },
  { file: "import-dialog.css", selector: ".sbom-dialog", value: "56px", why: "computed: same top offset as the component dialog" },
  { file: "project.css", selector: ".project-select-wrap .control-field", value: "37px", why: "computed: clears the icon, 1px border + 12px inset + 16px icon + 8px" },
  { file: "search.css", selector: ".search-field .control-field", value: "36px", why: "computed: clears the icon, 12px inset + 16px icon + 8px" },
  { file: "search.css", selector: ".search-status[data-i18n=\"searchFailed\"]::before", value: "3px", why: "optical: centres the 14px icon on the 20px first line" },
  { file: "shell.css", selector: ".site-container", value: "3vw", why: "fluid tutorial page gutter between --space-16 and --space-32" },
  { file: "shell.css", selector: ".language-btn.active-language::before", value: "2px", why: "optical: lifts the drawn check mark onto the label's centre line" },
  { file: "shell.css", selector: "body .main-tab, .app-nav-link", value: "13px", why: "border compensation: 13px + the 3px start bar = 16px" },
  { file: "shell.css", selector: ".app-nav-group > .main-tab", value: "5px", why: "border compensation: narrow screens, 5px + the 3px start bar = 8px, matching the end padding" },
  { file: "shell.css", selector: ".app-main", value: "var(--sidebar-width)", why: "layout token: the content starts after the fixed sidebar" },
  { file: "site.css", selector: ".site-visually-hidden, .site-skip:not(:focus)", value: "-1px", why: "standard visually-hidden pattern" },
  { file: "topology.css", selector: ".sbom-tab-close", value: "-1px", why: "border compensation: narrow screens, the 36px close button covers the tab border" },
  { file: "ui.css", selector: ".status-msg-error::before, .status-msg-warning::before", value: "3px", why: "optical: centres the 14px icon on the 20px first line" },
];

// Type scale: font sizes and line heights come in pairs, var(--text-STEP) with var(--line-STEP).
const TYPE_STEPS = ["sm", "md", "lg", "xl"];
// Font sizes off the scale, each with its reason.
const FONT_SIZE_ONE_OFF = [
  { file: "site.css", selector: "button, input, select, textarea", value: "100%", why: "form reset: controls take the size of their parent" },
];
// Line heights other than var(--line-STEP), inherit or 1, each with its reason.
const LINE_HEIGHT_ONE_OFF = [
  { file: "site.css", selector: "body", value: "1.5", why: "page default for text without its own size: the tutorial's long text at the 16px browser default; every app text sets its own size and line height" },
];

// Classes that templates or scripts write but no CSS rule styles.
const UNSTYLED_CLASSES = {
  // Behaviour hooks: scripts or tests look them up.
  "pager-next": "app.js finds the pager buttons by class",
  "pager-prev": "app.js finds the pager buttons by class",
  "version-delete-btn": "app.js and the browser tests find the row action by class",
  "version-load-btn": "app.js and the browser tests find the row action by class",
  "version-rename-btn": "app.js and the tests find the row action by class",
  // Markers: only written into markup today (candidates for removal).
  "cd-info-license": "marker in the component details info row",
  "cd-info-name": "marker in the component details info row",
  "cd-info-version": "marker in the component details info row",
  "cd-paths": "marker on the dependency-path section",
  "cd-remediation": "marker on the remediation section",
  "cd-vulns": "marker on the vulnerability section",
  "diff-cell-empty": "marker on the empty side of a comparison row",
  "diff-label": "marker on the compare field labels",
  "diff-row": "marker on comparison rows",
  "diff-row-added": "marker on comparison rows",
  "diff-row-changed": "marker on comparison rows",
  "diff-row-removed": "marker on comparison rows",
  "diff-vulns-before": "marker on the earlier vulnerability count",
  "history-th-actions": "marker on the actions column header",
  "project-field": "marker on the project select and name field",
  "sbom-summary-item": "marker on preview summary items",
  "search-chip": "marker on search result chips (styled through cd-chip)",
  "site-navigation": "marker on the tutorial page navigation",
  "status-msg-title": "marker on the topology error title",
  "topology-more-list": "marker on the revealed topology rows",
};

// ── Sources ──────────────────────────────────────────────────────────────────
const root = new URL("../../", import.meta.url);
const read = path => readFileSync(new URL(path, root), "utf8");
const cssFiles = readdirSync(new URL("static/css/", root)).filter(f => f.endsWith(".css")).sort();
const css = cssFiles.map(name => ({ name, path: "static/css/" + name, text: read("static/css/" + name) }));
const templates = ["templates/index.html", "templates/tutorial.html"].map(path => ({ path, text: read(path) }));
const scripts = readdirSync(new URL("static/js/", root), { recursive: true }).map(f => f.replaceAll("\\", "/"))
  .filter(f => f.endsWith(".js")).sort()
  .map(f => ({ path: "static/js/" + f, text: read("static/js/" + f) }));
const lineAt = (text, index) => text.slice(0, index).split("\n").length;

// Rules with their at-rule context and declarations (with line numbers); comments blanked out.
function parseCss({ name, text }) {
  const src = text.replace(/\/\*[\s\S]*?\*\//g, c => c.replace(/[^\n]/g, " "));
  const rules = [];
  const stack = [];
  let start = 0, depth = 0, quote = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quote) { if (c === quote && src[i - 1] !== "\\") quote = null; continue; }
    if (c === '"' || c === "'") { quote = c; continue; }
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (depth === 0 && c === "{") {
      const prelude = src.slice(start, i).trim().replace(/\s+/g, " ");
      const rule = { file: name, selector: prelude, at: stack.filter(r => r.selector.startsWith("@")).map(r => r.selector), line: lineAt(src, i), decls: [] };
      stack.push(rule);
      if (!prelude.startsWith("@")) rules.push(rule);
      start = i + 1;
    } else if (depth === 0 && (c === ";" || c === "}")) {
      const raw = src.slice(start, i);
      const top = stack[stack.length - 1];
      const colon = raw.indexOf(":");
      if (top && !top.selector.startsWith("@") && colon > 0) {
        const offset = start + raw.search(/\S/);
        top.decls.push({ prop: raw.slice(0, colon).trim().toLowerCase(), value: raw.slice(colon + 1).trim(), line: lineAt(src, offset) });
      }
      if (c === "}") stack.pop();
      start = i + 1;
    }
  }
  return rules;
}
const rules = css.flatMap(parseCss);
const where = (rule, decl) => `static/css/${rule.file}:${decl ? decl.line : rule.line}`;
const tokenBlock = rules.find(r => r.file === "site.css" && r.selector === ":root");

function report(errors, title) {
  assert.equal(errors.length, 0, `${title}\n${errors.map(e => "  " + e).join("\n")}`);
}

// ── 1. Colours ───────────────────────────────────────────────────────────────
const NAMED_COLOURS = new Set(("aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen").split(" "));

test("colours come only from the token block in site.css", () => {
  assert.ok(tokenBlock, "static/css/site.css — no :root token block found — keep the design tokens in the first :root rule of site.css");
  const errors = [];
  for (const rule of rules) {
    if (rule === tokenBlock) continue;
    for (const decl of rule.decls) {
      const value = decl.value.replace(/url\([^)]*\)/gi, "url()").replace(/"[^"]*"|'[^']*'/g, '""').replace(/var\(\s*--[\w-]+/g, "var(");
      const found = [
        ...(value.match(/#[0-9a-f]{3,8}\b/gi) || []),
        ...(value.match(/\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/gi) || []).map(f => f + "…)"),
        ...(value.match(/[a-z-]+/gi) || []).filter(w => NAMED_COLOURS.has(w.toLowerCase())),
      ];
      for (const colour of found) errors.push(`${where(rule, decl)} — "${decl.prop}: ${decl.value}" uses the colour ${colour} in ${rule.selector} — use a --color-* token (add one to the :root block in site.css if none fits)`);
    }
  }
  report(errors, "Raw colours outside the token block:");
});

// ── 2. Spacing ───────────────────────────────────────────────────────────────
const SPACING_PROP = /^(?:(margin|padding)(?:-[a-z-]+)?|(gap)|row-(gap)|column-(gap))$/;
const LENGTH = /(?<![\w.-])-?(?:\d*\.)?\d+(?:px|rem|em|vw|vh|vmin|vmax|ch|ex|lh|cqi|cqw|cqh|pt)\b/g;

test("spacing uses the --space-* scale or a listed raw value", () => {
  const errors = [];
  const usedOneOff = new Set();
  for (const rule of rules) {
    for (const decl of rule.decls) {
      const m = decl.prop.match(SPACING_PROP);
      if (!m) continue;
      const value = decl.value.replace(/var\(--space-\d+\)/g, " ");
      const raws = [...(value.match(/var\(--[\w-]+\)/g) || []), ...(value.replace(/var\([^)]*\)/g, " ").match(LENGTH) || [])];
      for (const raw of raws) {
        if (/^-?0(?:\.0+)?[a-z]*$/.test(raw)) continue;
        const oneOff = SPACING_ONE_OFF.find(e => e.file === rule.file && e.selector === rule.selector && e.value === raw);
        if (oneOff) { usedOneOff.add(oneOff); continue; }
        errors.push(`${where(rule, decl)} — "${decl.prop}: ${decl.value}" in ${rule.selector} uses the raw value ${raw} — use var(--space-4 … --space-40); if the design really needs ${raw}, add it to SPACING_ONE_OFF in tests/js/css-rules.test.mjs with the reason`);
      }
    }
  }
  for (const e of SPACING_ONE_OFF) if (!usedOneOff.has(e))
    errors.push(`tests/js/css-rules.test.mjs — SPACING_ONE_OFF entry ${e.value} for ${e.selector} (${e.file}) no longer matches any rule — delete the entry`);
  report(errors, "Spacing off the scale:");
});

// ── 3. Custom properties ─────────────────────────────────────────────────────
test("every var(--name) is defined in the token block or in the same file", () => {
  const global = new Set(tokenBlock.decls.filter(d => d.prop.startsWith("--")).map(d => d.prop));
  const local = new Map(cssFiles.map(f => [f, new Set()]));
  for (const rule of rules) for (const d of rule.decls) if (d.prop.startsWith("--")) local.get(rule.file).add(d.prop);
  const errors = [];
  for (const rule of rules) for (const decl of rule.decls) for (const [, name] of decl.value.matchAll(/var\(\s*(--[\w-]+)/g))
    if (!global.has(name) && !local.get(rule.file).has(name))
      errors.push(`${where(rule, decl)} — ${name} is used in ${rule.selector} but never defined — define it in the :root block of site.css or in ${rule.file}, or use an existing token`);
  report(errors, "Undefined custom properties:");
});

// ── 4. Classes ───────────────────────────────────────────────────────────────
// String literals inside ${…}: only alternatives of a ternary or "||" count as class names.
function literalAlternatives(expr) {
  return [...expr.matchAll(/(?:^|[?:]|\|\|)\s*(["'])([^"'`$]*)\1/g)].map(m => m[2]);
}
// Reads a class string starting at `i` (just after the opening quote) up to `close`, keeping
// static text and collecting ternary alternatives from ${…}. Returns the parts and the end index.
function readClassString(text, i, close) {
  let out = "", alts = [], prefixes = [];
  while (i < text.length && text[i] !== close) {
    if (text[i] === "$" && text[i + 1] === "{") {
      let depth = 1, j = i + 2;
      while (j < text.length && depth) { if (text[j] === "{") depth++; else if (text[j] === "}") depth--; j++; }
      const before = out.match(/([\w-]+)$/);
      if (before) { prefixes.push(before[1]); out = out.slice(0, -before[1].length); }
      alts.push(...literalAlternatives(text.slice(i + 2, j - 1)));
      out += " ";
      i = j;
    } else out += text[i++];
  }
  return { names: [...out.split(/\s+/), ...alts.flatMap(a => a.split(/\s+/))].filter(Boolean), prefixes, end: i };
}
function usedClasses() {
  const used = new Map(), prefixes = new Set();
  const add = (name, file, text, index) => {
    if (!/^-?[_a-zA-Z][\w-]*$/.test(name)) return;
    if (!used.has(name)) used.set(name, `${file}:${lineAt(text, index)}`);
  };
  for (const { path, text } of [...templates, ...scripts]) {
    for (const m of text.matchAll(/\bclass(?:Name)?\s*=\s*(["'`])/g)) {
      const r = readClassString(text, m.index + m[0].length, m[1]);
      r.names.forEach(n => add(n, path, text, m.index)); r.prefixes.forEach(p => prefixes.add(p));
    }
    // className = a ? "x" : "y";
    for (const m of text.matchAll(/\.className\s*=\s*([^;\n]*)/g))
      for (const s of literalAlternatives("=" + m[1].replace(/^/, ":"))) s.split(/\s+/).forEach(n => add(n, path, text, m.index));
    for (const m of text.matchAll(/classList\.(add|remove|toggle|contains|replace)\(([^)]*)\)/g)) {
      const args = [...m[2].matchAll(/(["'`])([^"'`]*)\1/g)].map(a => a[2]);
      (m[1] === "toggle" ? args.slice(0, 1) : args).forEach(s => s.split(/\s+/).forEach(n => add(n, path, text, m.index)));
    }
  }
  // For the reverse check, a class also counts as written when a script string literal
  // contains it as a whole word (class lists returned by helpers or passed as arguments).
  const words = new Set();
  for (const { text } of scripts)
    for (const m of text.matchAll(/(["'`])((?:\\.|(?!\1)[^\\])*?)\1/g)) m[2].split(/[^\w-]+/).forEach(w => words.add(w));
  return { used, prefixes, words };
}
function definedClasses() {
  const defined = new Map();
  for (const rule of rules) {
    const sel = rule.selector.replace(/\[[^\]]*\]/g, "").replace(/"[^"]*"|'[^']*'/g, "");
    for (const [, name] of sel.matchAll(/\.(-?[_a-zA-Z][\w-]*)/g)) if (!defined.has(name)) defined.set(name, where(rule));
  }
  return defined;
}

test("classes used in markup and scripts have a rule, and every styled class is used", () => {
  const { used, prefixes, words } = usedClasses();
  const defined = definedClasses();
  const errors = [];
  for (const [name, at] of used)
    if (!defined.has(name) && !(name in UNSTYLED_CLASSES))
      errors.push(`${at} — class "${name}" has no CSS rule — add a rule in the feature's CSS file, or list it in UNSTYLED_CLASSES in tests/js/css-rules.test.mjs with what uses it`);
  for (const name of Object.keys(UNSTYLED_CLASSES)) {
    if (defined.has(name)) errors.push(`${defined.get(name)} — "${name}" now has a rule — delete it from UNSTYLED_CLASSES`);
    else if (!used.has(name)) errors.push(`tests/js/css-rules.test.mjs — UNSTYLED_CLASSES lists "${name}", which nothing uses any more — delete the entry`);
  }
  const unused = [...defined].filter(([name]) => !used.has(name) && !words.has(name) && ![...prefixes].some(p => name.startsWith(p)));
  // No styled class was unused when this check was added, so an unused one fails.
  for (const [name, at] of unused) errors.push(`${at} — class "${name}" is styled but no template or script writes it — remove the dead rule, or write the class where it should apply`);
  report(errors, "Classes without a rule, or rules without a class:");
});

// ── 5. Type scale ────────────────────────────────────────────────────────────
// Font sizes as var(--text-STEP) and line heights as var(--line-STEP) (or inherit, or 1 on
// glyph boxes); a rule that sets both uses the same step; no step is smaller than 12px.
const sizeOf = decl => {
  if (decl.prop === "font-size") return decl.value.trim();
  if (decl.prop !== "font") return null;
  const m = decl.value.replace(/var\([^)]*\)/g, "").match(/(?<![\w.-])((?:\d*\.)?\d+(?:px|rem|em|pt|%))(?:\s*\/|\s+["'a-z])/i);
  return m ? m[1] : null;
};
const stepOf = (value, kind) => value.trim().match(new RegExp(`^var\\(--${kind}-(${TYPE_STEPS.join("|")})\\)$`))?.[1];

test("font sizes use the var(--text-*) steps", () => {
  const errors = [];
  const usedOneOff = new Set();
  for (const rule of rules) for (const decl of rule.decls) {
    if (TYPE_STEPS.some(step => decl.prop === `--text-${step}`)) {
      const px = decl.value.trim().match(/^(\d+(?:\.\d+)?)px$/)?.[1];
      if (!px || +px < 12) errors.push(`${where(rule, decl)} — ${decl.prop} is "${decl.value}" — a step is a px value of at least 12`);
      continue;
    }
    const size = sizeOf(decl);
    if (size === null || stepOf(size, "text")) continue;
    const oneOff = FONT_SIZE_ONE_OFF.find(e => e.file === rule.file && e.selector === rule.selector && e.value === size);
    if (oneOff) { usedOneOff.add(oneOff); continue; }
    errors.push(`${where(rule, decl)} — "${decl.prop}: ${decl.value}" in ${rule.selector} — use one of ${TYPE_STEPS.map(step => `var(--text-${step})`).join(", ")} from site.css; if it really must stay, add it to FONT_SIZE_ONE_OFF in tests/js/css-rules.test.mjs with the reason`);
  }
  for (const e of FONT_SIZE_ONE_OFF) if (!usedOneOff.has(e))
    errors.push(`tests/js/css-rules.test.mjs — FONT_SIZE_ONE_OFF entry ${e.value} for ${e.selector} (${e.file}) no longer matches any rule — delete the entry`);
  report(errors, "Font sizes off the type scale:");
});

test("line heights use the var(--line-*) steps", () => {
  const errors = [];
  const usedOneOff = new Set();
  for (const rule of rules) for (const decl of rule.decls) {
    if (decl.prop !== "line-height") continue;
    const value = decl.value.trim();
    if (stepOf(value, "line") || value === "inherit" || value === "1") continue;
    const oneOff = LINE_HEIGHT_ONE_OFF.find(e => e.file === rule.file && e.selector === rule.selector && e.value === value);
    if (oneOff) { usedOneOff.add(oneOff); continue; }
    errors.push(`${where(rule, decl)} — "line-height: ${value}" in ${rule.selector} — use the var(--line-*) step that matches the font size in effect (1 only on icon or glyph boxes); if it really must stay, add it to LINE_HEIGHT_ONE_OFF in tests/js/css-rules.test.mjs with the reason`);
  }
  for (const e of LINE_HEIGHT_ONE_OFF) if (!usedOneOff.has(e))
    errors.push(`tests/js/css-rules.test.mjs — LINE_HEIGHT_ONE_OFF entry ${e.value} for ${e.selector} (${e.file}) no longer matches any rule — delete the entry`);
  report(errors, "Line heights off the type scale:");
});

test("a rule that sets a font size and a line height uses the same step", () => {
  const errors = [];
  for (const rule of rules) {
    const size = rule.decls.filter(d => d.prop === "font-size").pop();
    const line = rule.decls.filter(d => d.prop === "line-height").pop();
    if (!size || !line) continue;
    const a = stepOf(size.value, "text"), b = stepOf(line.value, "line");
    if (a && b && a !== b)
      errors.push(`${where(rule, line)} — ${rule.selector} sets font-size var(--text-${a}) with line-height var(--line-${b}) — use var(--line-${a})`);
  }
  report(errors, "Font size and line height on different steps:");
});

// ── 6. Stylesheet links ──────────────────────────────────────────────────────
test("every stylesheet is linked and every link exists", () => {
  const errors = [];
  const linked = new Set();
  for (const { path, text } of templates) {
    for (const m of text.matchAll(/<link\b[^>]*\brel=["']stylesheet["'][^>]*>/g)) {
      const href = m[0].match(/\bhref=["']([^"']+)["']/)?.[1] ?? "";
      if (!href.startsWith("/static/") || !existsSync(new URL(href.slice(1), root)))
        errors.push(`${path}:${lineAt(text, m.index)} — stylesheet ${href || "(no href)"} does not exist — fix the path or add the file under static/css`);
      else linked.add(href.slice("/static/css/".length));
    }
  }
  for (const name of cssFiles) if (!linked.has(name))
    errors.push(`static/css/${name}:1 — not linked from any template — add a <link rel="stylesheet"> to the template that needs it, or delete the file`);
  report(errors, "Stylesheet links:");
});
