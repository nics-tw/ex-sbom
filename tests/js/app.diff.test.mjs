// SPDX-License-Identifier: MIT
// Compare view: row order, counts, filtering, the score cells, the per-side
// markers, and the controls' states, run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp(language = "en") {
  const elements = new Map();
  const makeEl = () => ({
    listeners: new Map(), attributes: {},
    innerHTML: "", textContent: "", value: "", style: {}, dataset: {},
    disabled: false,
    focus() { focused = this; },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener(type, listener) { this.listeners.set(type, listener); },
    appendChild(child) { return child; },
    replaceChildren(...children) { this.children = children; this.textContent = children.map(child => child.textContent ?? String(child)).join(""); },
    querySelector: () => null, querySelectorAll: () => [],
  });
  let focused = null;
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeEl());
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: makeEl, body: makeEl(), querySelector: () => null, querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
    setTimeout() {}, clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + "\n;globalThis.__test = { Diff, DiffTable, State, Api, i18n, compareLevels, compareCounts, compareVisibleLevels, compareScore };", sandbox);
  const app = sandbox.__test;
  app.State.language = language;
  return { ...app, getElementById, focused: () => focused };
}

const row = (name, extra = {}) => ({ name, ...extra });
// Values built inside the sandbox come from another realm: compare them as plain data.
const same = (actual, expected) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected);

test("rows are ordered by level, then removed, changed, added, then by name, whatever order the service sends", () => {
  const { compareLevels } = makeApp();
  const data = { by_level: {
    1: { added: [row("zeta"), row("Alpha"), row("beta")], removed: [row("moment")], changed: [], total_vulns_a: 4, total_vulns_b: 2 },
    0: { added: [row("lodash")], removed: [], changed: [row("axios"), row("Axios", { version_a: "2" }), row("Axios", { version_a: "1" })], total_vulns_a: 4, total_vulns_b: 5 },
  } };
  const reversed = { by_level: Object.fromEntries(Object.entries(data.by_level).reverse().map(([k, v]) =>
    [k, { ...v, added: [...v.added].reverse(), changed: [...v.changed].reverse() }])) };
  for (const input of [data, reversed]) {
    const levels = compareLevels(input);
    same(levels.map(l => l.level), [0, 1]);
    same(levels[0].rows.map(r => `${r.type}:${r.item.name}${r.item.version_a ?? ""}`),
      ["changed:Axios1", "changed:Axios2", "changed:axios", "added:lodash"]);
    same(levels[1].rows.map(r => `${r.type}:${r.item.name}`),
      ["removed:moment", "added:Alpha", "added:beta", "added:zeta"]);
  }
});

test("counts cover the whole comparison; a type filter keeps level figures and drops levels without a match", () => {
  const { compareLevels, compareCounts, compareVisibleLevels } = makeApp();
  const levels = compareLevels({ by_level: {
    0: { added: [row("a")], changed: [row("c")], total_vulns_a: 1, total_vulns_b: 2 },
    1: { removed: [row("r")], total_vulns_a: 3, total_vulns_b: 0 },
    2: { total_vulns_a: 0, total_vulns_b: 4 },
    3: { total_vulns_a: 5, total_vulns_b: 5 },
  } });
  same(levels.map(l => l.level), [0, 1, 2]);
  same(compareCounts(levels), { all: 3, added: 1, removed: 1, changed: 1 });
  same(compareVisibleLevels(levels, "all").map(l => l.level), [0, 1, 2]);
  const added = compareVisibleLevels(levels, "added");
  same(added.map(l => [l.level, l.vulnsA, l.vulnsB, l.rows.length]), [[0, 1, 2, 1]]);
  same(compareVisibleLevels(levels, "removed").map(l => l.level), [1]);
});

test("score cells: percentages, no complete data, no data and a side without findings", () => {
  const { compareScore } = makeApp("zh");
  const item = { vulns_a: 2, vulns_b: 1, max_cvss_a: "6.5", max_cvss_b: "", max_epss_a: "0.042", max_lev_a: "0.00001", max_lev_b: "0" };
  assert.equal(compareScore("cvss", item, "a").text, "6.5");
  assert.equal(compareScore("cvss", item, "b").text, "無資料");
  assert.equal(compareScore("epss", item, "a").text, "4.20%");
  assert.equal(compareScore("epss", item, "b").text, "無完整資料");
  assert.equal(compareScore("lev", item, "a").text, "< 0.01%");
  assert.equal(compareScore("lev", item, "b").text, "0.00%");
  assert.equal(compareScore("epss", { vulns_b: 0, max_epss_b: "0.5" }, "b").text, "—");
});

test("the table shows arrows only for changed values, the B-side severity and per-side markers", () => {
  const { DiffTable, compareLevels } = makeApp("zh");
  const levels = compareLevels({ by_level: { 0: {
    changed: [
      row("axios", { version_a: "1.5.1", version_b: "1.6.0", vulns_a: 4, vulns_b: 1, max_cvss_a: "7.5", max_cvss_b: "5.3", max_epss_a: "0.084", max_epss_b: "0.012", max_lev_a: "0.12", max_lev_b: "0.021", has_vuln: true }),
      row("fixed", { version_a: "1.0", version_b: "1.1", vulns_a: 2, vulns_b: 0, max_cvss_a: "9.8", has_vuln: true }),
    ],
    removed: [row("moment", { version_a: "2.29.1", vulns_a: 2, max_cvss_a: "5.3", max_epss_a: "0.015", max_lev_a: "0.032", has_vuln: true })],
    added: [row("express", { version_b: "4.0", vulns_b: 0, has_vuln_dep: true })],
    total_vulns_a: 8, total_vulns_b: 1,
  } } });
  const html = DiffTable.table(levels, "v1.1.0", "v1.2.0");
  const rows = html.split('<tr class="diff-row ').slice(1);
  const [moment, axios, fixed, express] = rows;
  assert.match(html, /<caption id="diff-caption" class="site-visually-hidden">版本比對：v1\.1\.0 → v1\.2\.0<\/caption>/);
  assert.equal((html.match(/<th scope="col">/g) || []).length, 7);
  assert.match(html, /層級 0<\/span>\s*<span class="diff-level-vulns">漏洞：8 → 1</);
  // changed row: both versions open their own side; arrow form; severity of B
  assert.match(axios, /data-sbom="v1\.1\.0" data-component="axios">1\.5\.1<[\s\S]*data-sbom="v1\.2\.0" data-component="axios">1\.6\.0</);
  assert.match(axios, /4 → 1/);
  assert.match(axios, /7\.5 → 5\.3<\/span><span class="severity-marker severity-medium">中</);
  assert.match(axios, /8\.40% → 1\.20%/);
  assert.match(axios, /diff-marker-direct/);
  // B side has no findings: no known-vulnerability marker although has_vuln is set
  assert.doesNotMatch(fixed, /diff-marker-direct/);
  assert.match(fixed, /9\.8 → <span class="diff-value-missing">—<\/span>/);
  assert.doesNotMatch(fixed, /severity-marker/);
  // removed row: A side only, marker from A's findings, no severity marker
  assert.match(moment, /^diff-row-removed/);
  assert.match(moment, /diff-marker-direct/);
  assert.doesNotMatch(moment, /severity-marker|→/);
  assert.match(moment, /1\.50%/);
  // added row without findings: dependency marker from the shared flag, no scores
  assert.doesNotMatch(express, /diff-marker-direct/);
  assert.match(express, /diff-marker-dependency/);
});

test("same version on both sides disables swap only; one version explains why compare is off", async () => {
  const { Diff, State, Api, getElementById } = makeApp("zh");
  State.projectID = "P";
  Api.listVersions = async () => ({ data: [{ version: "v2" }, { version: "v1" }] });
  await Diff.openInPanel();
  const a = getElementById("diff-select-a"), b = getElementById("diff-select-b");
  const swap = getElementById("diff-swap-btn"), compare = getElementById("diff-compare-btn");
  assert.equal(swap.disabled, false);
  b.value = a.value;
  b.listeners.get("change")();
  assert.equal(swap.disabled, true);
  assert.equal(compare.disabled, false);
  await Diff._run();
  assert.equal(getElementById("diff-status").textContent, "請選擇兩個不同的 SBOM。");

  Api.listVersions = async () => ({ data: [{ version: "v1" }] });
  await Diff.openInPanel();
  assert.equal(a.value, "v1");
  assert.equal(compare.disabled, true);
  assert.equal(swap.disabled, true);
  assert.match(getElementById("diff-result").innerHTML, /至少需要兩個版本才能比對。/);
});

test("B starts on the newest version and A on the one before it; one version fills both; none disables both", async () => {
  const { Diff, State, Api, getElementById } = makeApp("zh");
  State.projectID = "P";
  const a = () => getElementById("diff-select-a"), b = () => getElementById("diff-select-b");
  // The service lists versions newest first.
  Api.listVersions = async () => ({ data: [{ version: "v3" }, { version: "v2" }, { version: "v1" }] });
  await Diff.openInPanel();
  assert.deepEqual([a().value, b().value], ["v2", "v3"]);
  assert.equal(getElementById("diff-compare-btn").disabled, false);

  Api.listVersions = async () => ({ data: [{ version: "v2" }, { version: "v1" }] });
  await Diff.openInPanel();
  assert.deepEqual([a().value, b().value], ["v1", "v2"]);

  Api.listVersions = async () => ({ data: [{ version: "v1" }] });
  await Diff.openInPanel();
  assert.deepEqual([a().value, b().value], ["v1", "v1"]);
  assert.equal(getElementById("diff-compare-btn").disabled, true);

  for (const data of [[], undefined]) {
    Api.listVersions = async () => ({ data });
    await Diff.openInPanel();
    assert.deepEqual([a().disabled, b().disabled], [true, true]);
    assert.equal(getElementById("diff-compare-btn").disabled, true);
    assert.equal(getElementById("diff-swap-btn").disabled, true);
    assert.match(getElementById("diff-result").innerHTML, /至少需要兩個版本才能比對。/);
  }
});

test("a failed version list offers 重試, which loads the list again", async () => {
  const { Diff, State, Api, getElementById } = makeApp("zh");
  State.projectID = "P";
  Api.listVersions = async () => { throw new Error("boom"); };
  await Diff.openInPanel();
  const result = getElementById("diff-result");
  assert.match(result.textContent, /無法載入版本，請重新開啟「版本比對」再試一次。/);
  const retry = result.children.at(-1).children.at(-1);
  assert.equal(retry.textContent, "重試");
  Api.listVersions = async () => ({ data: [{ version: "v2" }, { version: "v1" }] });
  await retry.listeners.get("click")();
  assert.equal(getElementById("diff-compare-btn").disabled, false);
  assert.equal(result.innerHTML, "");
});

test("filter pills change only the table, without a request; a new selection resets them", async () => {
  const { Diff, State, Api, getElementById } = makeApp();
  State.projectID = "P";
  Api.listVersions = async () => ({ data: [{ version: "v2" }, { version: "v1" }] });
  await Diff.openInPanel();
  let requests = 0;
  Api.diff = async () => { requests++; return { data: { by_level: { 0: {
    added: [row("new-lib", { version_b: "1" })], removed: [row("old-lib", { version_a: "1" })], changed: [], total_vulns_a: 0, total_vulns_b: 0,
  } } } }; };
  await Diff._run();
  const result = getElementById("diff-result"), table = getElementById("diff-table");
  const toolbar = result.innerHTML;
  assert.match(toolbar, /value="all" class="site-visually-hidden" checked/);
  assert.match(toolbar, /All \(2\)[\s\S]*Added \(1\)[\s\S]*Removed \(1\)[\s\S]*Changed \(0\)/);
  assert.match(table.innerHTML, /new-lib[\s\S]*old-lib|old-lib[\s\S]*new-lib/);

  result.listeners.get("change")({ target: { name: "diff-filter", checked: true, value: "added" } });
  assert.equal(requests, 1);
  assert.equal(result.innerHTML, toolbar);
  assert.match(table.innerHTML, /new-lib/);
  assert.doesNotMatch(table.innerHTML, /old-lib/);

  result.listeners.get("change")({ target: { name: "diff-filter", checked: true, value: "changed" } });
  assert.match(table.innerHTML, /No components match the filters\./);
  assert.equal(getElementById("diff-status").textContent, "No components match the filters.");

  // A language change keeps the filter.
  State.language = "zh";
  Diff.translate();
  assert.match(result.innerHTML, /value="changed" class="site-visually-hidden" checked/);
  assert.match(table.innerHTML, /沒有符合篩選條件的元件。/);

  getElementById("diff-select-a").listeners.get("change")();
  await Diff._run();
  assert.match(result.innerHTML, /value="all" class="site-visually-hidden" checked/);
  assert.equal(requests, 2);
});
