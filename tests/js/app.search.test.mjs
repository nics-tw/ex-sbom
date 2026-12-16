// SPDX-License-Identifier: MIT
// Search panel and import preview helpers: result order, categories, row
// labels, the panel's states, the six severity counts and the preview error
// sentences, run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp(language = "en") {
  const elements = new Map();
  const makeEl = () => {
    const classes = new Set();
    return {
      listeners: new Map(), attributes: {},
      innerHTML: "", textContent: "", value: "", style: {}, dataset: {}, className: "",
      disabled: false, hidden: false,
      focus() { focused = this; },
      setAttribute(name, value) { this.attributes[name] = String(value); },
      classList: {
        add: name => classes.add(name), remove: name => classes.delete(name),
        toggle: (name, force) => { const on = force ?? !classes.has(name); if (on) classes.add(name); else classes.delete(name); return on; },
        contains: name => classes.has(name),
      },
      addEventListener(type, listener) { this.listeners.set(type, listener); },
      appendChild(child) { return child; },
      querySelector: () => null, querySelectorAll: () => [],
    };
  };
  let focused = null;
  const timers = new Set();
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeEl());
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: makeEl, body: makeEl(), querySelector: () => null, querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console: { ...console, error() {} }, AbortController, Intl,
    setTimeout(callback) { timers.add(callback); return callback; },
    clearTimeout(callback) { timers.delete(callback); },
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + "\n;globalThis.__test = { Search, State, Api, searchCounts, sortSearchResults, filterSearchResults, searchResultsHtml, searchFilterHtml, previewSeverityCounts, previewErrorKey };", sandbox);
  const app = sandbox.__test;
  app.State.language = language;
  return { ...app, getElementById, timers, focused: () => focused, document: sandbox.document };
}

const same = (actual, expected) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected);
const hit = extra => ({ level: 1, has_vuln: false, has_vuln_dep: false, vuln_count: 0, ...extra });
const sample = [
  hit({ sbom: "v1.0.2-rc1", component: "cve-2021-fixtures", version: "2.0.4", match_type: "component", level: 0, has_vuln_dep: true }),
  hit({ sbom: "v1.2.0", component: "lodash", version: "4.17.20", match_type: "vuln", vuln_id: "CVE-2021-23337", cvss_score: "7.2", has_vuln: true, vuln_count: 1, level: 0 }),
  hit({ sbom: "v1.0.2-rc1", component: "cve-2021-scanner", version: "1.1.0", match_type: "component", vuln_count: 2, has_vuln: true }),
  hit({ sbom: "v1.2.0", component: "minimist", version: "1.2.5", match_type: "vuln", vuln_id: "CVE-2021-44906", cvss_score: "9.8", has_vuln: true, vuln_count: 1 }),
];

test("search hits: vulnerabilities first, by CVSS, then components by findings, whatever order the service sends", () => {
  const { sortSearchResults } = makeApp();
  const expected = ["minimist", "lodash", "cve-2021-scanner", "cve-2021-fixtures"];
  for (const input of [sample, [...sample].reverse(), [sample[2], sample[0], sample[3], sample[1]]]) {
    same(sortSearchResults(input).map(r => r.component), expected);
  }
});

test("search ties fall back to version (newest name first), component, identifier", () => {
  const { sortSearchResults } = makeApp();
  const rows = [
    hit({ sbom: "v1.9", component: "b", match_type: "vuln", vuln_id: "GHSA-2" }),
    hit({ sbom: "v1.10", component: "b", match_type: "vuln", vuln_id: "GHSA-1" }),
    hit({ sbom: "v1.9", component: "a", match_type: "vuln", vuln_id: "MAL-2" }),
    hit({ sbom: "v1.9", component: "a", match_type: "vuln", vuln_id: "MAL-10" }),
    hit({ sbom: "v1.9", component: "a", match_type: "vuln", vuln_id: "X", cvss_score: "0.0" }),
  ];
  same(sortSearchResults(rows).map(r => `${r.sbom}/${r.component}/${r.vuln_id}`),
    ["v1.9/a/X", "v1.10/b/GHSA-1", "v1.9/a/MAL-2", "v1.9/a/MAL-10", "v1.9/b/GHSA-2"]);
  same(sortSearchResults([...rows].reverse()).map(r => r.vuln_id), ["X", "GHSA-1", "MAL-2", "MAL-10", "GHSA-2"]);
});

test("search pills count the whole result and filter by category", () => {
  const { searchCounts, filterSearchResults, searchFilterHtml } = makeApp("zh");
  same(searchCounts(sample), { all: 4, component: 2, vuln: 2 });
  same(filterSearchResults(sample, "vuln").map(r => r.component), ["lodash", "minimist"]);
  same(filterSearchResults(sample, "all").length, 4);
  const html = searchFilterHtml(searchCounts(sample), "component");
  assert.match(html, /全部 \(4 筆\)/);
  assert.match(html, /value="component" class="site-visually-hidden" checked/);
  assert.match(html, /<legend class="site-visually-hidden">搜尋結果類別<\/legend>/);
});

test("search rows name the hit's kind for any identifier scheme, one marker, CVSS only when valid", () => {
  const { searchResultsHtml } = makeApp("zh");
  const html = searchResultsHtml([
    hit({ sbom: "R1", component: "a", version: "1", match_type: "vuln", vuln_id: "GHSA-xxxx", cvss_score: "", vuln_summary: "<b>x</b>", has_vuln: true, has_vuln_dep: true }),
    hit({ sbom: "R1", component: "b", version: "", match_type: "vuln", vuln_id: "MAL-2024-1", cvss_score: "11" }),
    hit({ sbom: "R2", component: "c", version: "2", match_type: "component", level: 0, vuln_count: 3, has_vuln_dep: true }),
  ]);
  assert.doesNotMatch(html, />\[?CVE\]?</);
  assert.equal(html.match(/\[弱點\]/g).length, 2);
  assert.match(html, /\[元件\]/);
  assert.match(html, /GHSA-xxxx · &lt;b&gt;x&lt;\/b&gt;/);
  assert.match(html, /<span class="search-detail">MAL-2024-1<\/span>/);
  assert.match(html, /所屬版本：R2/);
  assert.match(html, /直接使用之元件/);
  assert.match(html, /3 個漏洞/);
  assert.equal(html.match(/result-status-direct/g).length, 1);
  assert.equal(html.match(/result-status-dependency/g).length, 1);
  assert.match(searchResultsHtml([]), /找不到符合條件的結果。/);
});

test("search panel states: searching from the keystroke, results, failure with retry, cleared", async () => {
  const { Search, State, Api, getElementById, timers, document } = makeApp();
  State.projectID = "P";
  const input = getElementById("search-input");
  const status = getElementById("search-status");
  const retry = getElementById("search-retry-btn");
  const popover = getElementById("search-popover");
  let reply = () => ({ data: { results: sample, total: 4 } });
  Api.search = async () => reply();

  input.value = "cve";
  Search.schedule("cve");
  assert.equal(status.textContent, "Searching…");
  assert.equal(popover.dataset.state, "searching");
  assert.match(getElementById("search-status-box").className, /status-msg-loading/);
  for (const callback of [...timers]) callback();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, "Search results: 4");
  assert.match(getElementById("search-filter").innerHTML, /All \(4\)/);
  assert.match(getElementById("search-results").innerHTML, /minimist/);
  assert.equal(retry.classList.contains("hidden"), true);

  // The versions changed while focus is on a pill: the query runs again and
  // focus stays in the panel.
  const pill = { focused: 0, focus() { this.focused++; } };
  document.activeElement = { closest: selector => (selector === "#search-filter" ? {} : null) };
  document.querySelector = selector => (selector === "#search-filter input:checked" ? pill : null);
  Search.refresh();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, "Search results: 4");
  assert.equal(pill.focused, 1);
  document.activeElement = null;
  document.querySelector = () => null;

  Search.setCategory("component");
  assert.doesNotMatch(getElementById("search-results").innerHTML, /minimist/);
  assert.equal(status.textContent, "Search results: 4");

  reply = () => { throw new Error("offline"); };
  Search.retry();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, "Could not complete the search. Please try again.");
  assert.equal(retry.classList.contains("hidden"), false);
  assert.equal(getElementById("search-results").innerHTML, "");

  // The service's own text replaces the fallback and survives a language change.
  reply = () => { throw Object.assign(new Error("x"), { status: 400, serviceText: "query parameter 'q' is required" }); };
  Search.retry();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, "query parameter 'q' is required");
  assert.equal(status.dataset.i18n, undefined);
  assert.equal(retry.classList.contains("hidden"), false);
  State.language = "zh";
  Search.translate();
  assert.equal(status.textContent, "query parameter 'q' is required");
  State.language = "en";

  reply = () => ({ data: { results: [], total: 0 } });
  Search.retry();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(status.textContent, "No results found.");
  assert.equal(popover.dataset.state, "empty");

  Search.clear();
  assert.equal(status.textContent, "");
  assert.equal(popover.dataset.state, "idle");
  assert.equal(input.value, "");
});

test("import preview: six severity counts from the listed findings; errors by status only", () => {
  const { previewSeverityCounts, previewErrorKey } = makeApp();
  same(previewSeverityCounts({
    a: { vulns: [{ cvss_score: "9.8" }, { cvss_score: "7.0" }, { cvss_score: "" }, { cvss_score: "0.0" }] },
    b: { vulns: [{ cvss_score: "4" }, { cvss_score: "0.1" }, { cvss_score: "abc" }, {}] },
    c: { vuln_number: 5 },
    d: null,
  }), { Critical: 1, High: 1, Medium: 1, Low: 1, None: 1, Unknown: 3 });
  same(previewSeverityCounts(undefined), { Critical: 0, High: 0, Medium: 0, Low: 0, None: 0, Unknown: 0 });
  same([400, 413, 502, 500, 404, 0].map(previewErrorKey),
    ["uploadUnreadable", "uploadTooLarge", "uploadScanFailed", "uploadPreviewError", "uploadPreviewError", "uploadPreviewError"]);
});
