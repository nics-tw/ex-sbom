// SPDX-License-Identifier: MIT
// Compare view: row order, counts, filtering, the whole-SBOM summary, the
// score cells, the per-side markers, change reasons, declared versions and the
// controls' states, run against a small fake DOM.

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
  vm.runInContext(appJs + "\n;globalThis.__test = { Diff, DiffTable, State, Api, i18n, compareLevels, compareCounts, compareVisibleLevels, compareScore, compareScoreCell, compareWholeSummary, compareHasSideFlags, compareMarkers, compareReasons, compareDeclaredNotes };", sandbox);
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

test("score cells: percentages, undetermined, no data and a side without findings", () => {
  const { compareScore } = makeApp("zh");
  const item = { vulns_a: 2, vulns_b: 1, max_cvss_a: "6.5", max_cvss_b: "", max_epss_a: "0.042", max_lev_a: "0.00001", max_lev_b: "0" };
  assert.equal(compareScore("cvss", item, "a").text, "6.5");
  assert.equal(compareScore("cvss", item, "b").text, "無資料");
  assert.equal(compareScore("epss", item, "a").text, "4.20%");
  assert.equal(compareScore("epss", item, "b").text, "無資料");
  assert.equal(compareScore("epss", { ...item, max_epss_partial_b: true }, "b").text, "無法確定");
  assert.equal(compareScore("cvss", { ...item, max_cvss_partial_b: true }, "b").text, "無資料");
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
  assert.match(fixed, /<span class="diff-sides">9\.8 → <span class="diff-value-missing">—<\/span><\/span>/);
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

test("two versions without a changed row still show the whole-SBOM summary", async () => {
  const { Diff, State, Api, getElementById } = makeApp("zh");
  State.projectID = "P";
  Api.listVersions = async () => ({ data: [{ version: "v2" }, { version: "v1" }] });
  await Diff.openInPanel();
  const counts = { critical: 2, high: 3, medium: 1, low: 0, none: 0, unknown: 0 };
  Api.diff = async () => ({ data: { by_level: {}, total_vulns_a: 6, total_vulns_b: 6, severity_counts_a: counts, severity_counts_b: counts } });
  await Diff._run();
  const html = getElementById("diff-result").innerHTML;
  assert.match(html, /class="diff-whole"[\s\S]*總漏洞數：6 → 6[\s\S]*重大<\/span>[\s\S]*2 → 2[\s\S]*這兩個版本沒有差異。/);
  assert.equal(getElementById("diff-status").textContent, "這兩個版本沒有差異。");
  // An answer without data is a failure, not "no differences".
  Api.diff = async () => ({ data: null });
  await Diff._run();
  assert.doesNotMatch(getElementById("diff-result").innerHTML, /這兩個版本沒有差異。/);
  assert.match(getElementById("diff-result").innerHTML, /無法比對這兩個版本，請再試一次。/);
  // A service without the totals: the message alone, as before.
  Api.diff = async () => ({ data: { by_level: {} } });
  await Diff._run();
  assert.doesNotMatch(getElementById("diff-result").innerHTML, /diff-whole/);
  assert.match(getElementById("diff-result").innerHTML, /這兩個版本沒有差異。/);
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

test("the whole-SBOM summary comes from the service's totals; without them there is none", () => {
  const { compareWholeSummary, DiffTable } = makeApp("zh");
  const data = { by_level: {}, total_vulns_a: 11, total_vulns_b: 9,
    severity_counts_a: { critical: 1, high: 3, medium: 4, low: 2, none: 0, unknown: 1 },
    severity_counts_b: { critical: 2, high: 2, medium: 3, low: 1, unknown: 1 } };
  same(compareWholeSummary(data), { total: [11, 9], severities: [
    ["Critical", 1, 2], ["High", 3, 2], ["Medium", 4, 3], ["Low", 2, 1], ["None", 0, 0], ["Unknown", 1, 1]] });
  same(compareWholeSummary({ total_vulns_a: 0, total_vulns_b: 3 }), { total: [0, 3], severities: null });
  assert.equal(compareWholeSummary({ by_level: {} }), null);
  assert.equal(compareWholeSummary({ total_vulns_a: 1 }), null);
  const counts = { all: 1, added: 1, removed: 0, changed: 0 };
  const html = DiffTable.toolbar(counts, "all", compareWholeSummary(data));
  const text = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  assert.match(text, /整份 SBOM 總漏洞數：11 → 9 重大 1 → 2 高 3 → 2 中 4 → 3 低 2 → 1 無 0 → 0 未知 1 → 1/);
  assert.match(html, /<span class="severity-marker severity-critical">重大<\/span>/);
  assert.ok(html.indexOf("diff-whole") < html.indexOf("diff-filter"), "the summary comes before the pills");
  assert.match(text, /共 1 項新增、0 項移除、0 項變更/);
  // Older data: the card shows what it showed before (pills and summary line only).
  assert.doesNotMatch(DiffTable.toolbar(counts, "all", null), /diff-whole/);
  assert.doesNotMatch(DiffTable.toolbar(counts, "all"), /diff-whole/);
});

test("markers describe side B when the response has per-side flags, decided for the whole response", () => {
  const { compareHasSideFlags, compareMarkers } = makeApp();
  const level = rows => ({ by_level: { 0: { changed: rows, total_vulns_a: 0, total_vulns_b: 0 } } });
  // Per-side flags are left out when false: one row with any of them, or the
  // whole-SBOM severity counts, mark the response.
  assert.equal(compareHasSideFlags(level([row("a", { has_vuln: true }), row("b", { has_vuln_dep_a: true })])), true);
  assert.equal(compareHasSideFlags({ ...level([row("a", { has_vuln: true })]), severity_counts_a: {}, severity_counts_b: {} }), true);
  assert.equal(compareHasSideFlags(level([row("a", { has_vuln: true, has_vuln_dep: true, vulns_b: 1 })])), false);
  assert.equal(compareHasSideFlags({}), false);
  // Per side: B only; A's findings or dependency do not count; removed rows have none.
  same(compareMarkers("changed", { has_vuln: true, has_vuln_a: true, vulns_a: 2, has_vuln_dep: true, has_vuln_dep_a: true }, true), []);
  same(compareMarkers("changed", { has_vuln_b: true, has_vuln_dep_b: true }, true), ["direct", "dependency"]);
  same(compareMarkers("added", { has_vuln_dep_b: true }, true), ["dependency"]);
  same(compareMarkers("removed", { has_vuln_a: true, vulns_a: 2, has_vuln_dep_a: true }, true), []);
  // Older data: as before (the shown side's findings, the shared dependency flag).
  same(compareMarkers("changed", { vulns_b: 1, has_vuln_dep: true }, false), ["direct", "dependency"]);
  same(compareMarkers("changed", { vulns_a: 3, has_vuln: true }, false), []);
  same(compareMarkers("removed", { vulns_a: 2, has_vuln: true }, false), ["direct"]);
});

test("the table applies the per-side rule to every row of a response that has the flags", () => {
  const { DiffTable, compareLevels, compareHasSideFlags } = makeApp("zh");
  const data = { by_level: { 0: {
    changed: [row("fixed", { version_a: "1", version_b: "2", vulns_a: 1, has_vuln: true, has_vuln_a: true, has_vuln_dep: true })],
    removed: [row("gone", { version_a: "1", vulns_a: 2, has_vuln: true })],
    added: [row("new", { version_b: "1", vulns_b: 1, has_vuln: true, has_vuln_b: true })],
    total_vulns_a: 3, total_vulns_b: 1,
  } } };
  const html = DiffTable.table(compareLevels(data), "A", "B", { sideFlags: compareHasSideFlags(data) });
  const [gone, fixed, added] = html.split('<tr class="diff-row ').slice(1);
  assert.doesNotMatch(gone, /diff-marker/);
  assert.doesNotMatch(fixed, /diff-marker/);
  assert.match(added, /diff-marker-direct">具有已知漏洞</);
  assert.doesNotMatch(added, /diff-marker-dependency/);
});

test("change reasons: a muted line in the service's order with the language's separator, none with a version change", () => {
  const { compareReasons, DiffTable, compareLevels, State } = makeApp("zh");
  const reasons = ["vuln_count", "vuln_dep", "vuln_risk"];
  assert.equal(compareReasons("changed", { change_reasons: reasons }), "變更原因：漏洞數改變、相依元件的漏洞狀態改變、弱點風險資料改變");
  assert.equal(compareReasons("changed", { change_reasons: ["vuln_risk", "level", "installed_version"] }), "變更原因：弱點風險資料改變、相依層級改變、實際安裝版本改變");
  assert.equal(compareReasons("changed", { change_reasons: ["level", "version"] }), null);
  assert.equal(compareReasons("changed", {}), null);
  assert.equal(compareReasons("changed", { change_reasons: [] }), null);
  assert.equal(compareReasons("added", { change_reasons: ["vuln_count"] }), null);
  State.language = "en";
  assert.equal(compareReasons("changed", { change_reasons: reasons }), "Why changed: vulnerability count changed, vulnerable dependencies changed, risk data changed");
  assert.equal(compareReasons("changed", { change_reasons: ["level"] }), "Why changed: dependency level changed");
  const html = DiffTable.table(compareLevels({ by_level: { 0: { changed: [
    row("qs", { version_a: "6.11.0", version_b: "6.11.0", vulns_a: 2, vulns_b: 2, change_reasons: ["level"] }),
    row("axios", { version_a: "1.5.1", version_b: "1.6.0", change_reasons: ["version", "vuln_count"] }),
  ] } } }), "A", "B");
  const [axios, qs] = html.split('<tr class="diff-row ').slice(1);
  // Under the name, after the markers.
  assert.match(qs, /<span class="diff-name">qs<\/span><span class="diff-marker diff-marker-direct">Known vulnerability<\/span><span class="diff-reasons">Why changed: dependency level changed<\/span>/);
  assert.doesNotMatch(axios, /diff-reasons/);
});

test("probability cells: value, undetermined, no data and no findings, for one side and for two", () => {
  const { compareScoreCell } = makeApp("zh");
  const cell = (kind, type, item) => compareScoreCell(kind, type, item).values.map(v => v.text).join(" → ");
  // One side (added: B; removed: A)
  assert.equal(cell("epss", "added", { vulns_b: 1, max_epss_b: "0.012" }), "1.20%");
  assert.equal(cell("lev", "added", { vulns_b: 1, max_lev_partial_b: true }), "無法確定");
  assert.equal(cell("lev", "added", { vulns_b: 1 }), "無資料");
  assert.equal(cell("lev", "added", {}), "—");
  assert.equal(cell("lev", "removed", { vulns_a: 2, max_lev_partial_a: true }), "無法確定");
  // Two sides
  assert.equal(cell("epss", "changed", { vulns_a: 4, vulns_b: 1, max_epss_a: "0.084", max_epss_b: "0.012" }), "8.40% → 1.20%");
  assert.equal(cell("epss", "changed", { vulns_a: 2, vulns_b: 1, max_epss_a: "0.042" }), "4.20% → 無資料");
  assert.equal(cell("lev", "changed", { vulns_a: 2, vulns_b: 1, max_lev_partial_a: true, max_lev_partial_b: true }), "無法確定");
  assert.equal(cell("epss", "changed", { vulns_a: 2, vulns_b: 1, max_epss_partial_a: true, max_epss_b: "0.2" }), "無法確定 → 20.00%");
  assert.equal(cell("epss", "changed", { vulns_a: 2, vulns_b: 2, max_epss_a: "0.0042", max_epss_b: "0.0042" }), "0.42%");
  // One side without findings: that side reads "—", so the change shows.
  assert.equal(cell("epss", "changed", { vulns_a: 1, max_epss_a: "0.0042" }), "0.42% → —");
  assert.equal(cell("lev", "changed", { vulns_a: 1, max_lev_partial_a: true }), "無法確定 → —");
  assert.equal(cell("cvss", "changed", { vulns_a: 1, max_cvss_a: "7.5" }), "7.5 → —");
  assert.equal(cell("epss", "changed", { vulns_b: 1, max_epss_b: "0.015" }), "— → 1.50%");
  assert.equal(cell("epss", "changed", {}), "—");
});

test("the version actually used is shown with a note of the declared value", () => {
  const { compareDeclaredNotes, DiffTable, compareLevels, State } = makeApp("zh");
  same(compareDeclaredNotes("added", { version_b: "UNKNOWN", effective_version_b: "0.0.8" }), ["宣告為 UNKNOWN"]);
  same(compareDeclaredNotes("removed", { version_a: "latest", effective_version_a: "2.1.0" }), ["宣告為 latest"]);
  same(compareDeclaredNotes("changed", { version_a: "1.3.0", version_b: "UNKNOWN", effective_version_b: "1.3.0" }), ["B 宣告為 UNKNOWN"]);
  same(compareDeclaredNotes("changed", { version_a: "UNKNOWN", effective_version_a: "1.0.0", version_b: "1.1.0" }), ["A 宣告為 UNKNOWN"]);
  same(compareDeclaredNotes("changed", { version_a: "UNKNOWN", effective_version_a: "1.0.0", version_b: "UNKNOWN", effective_version_b: "1.1.0" }), ["宣告為 UNKNOWN"]);
  same(compareDeclaredNotes("changed", { version_a: "*", effective_version_a: "1.0.0", version_b: "latest", effective_version_b: "1.1.0" }), ["A 宣告為 *", "B 宣告為 latest"]);
  same(compareDeclaredNotes("changed", { version_a: "1.0.0", version_b: "1.1.0" }), []);
  same(compareDeclaredNotes("added", { version_b: "1.0.0", effective_version_b: "1.0.0" }), []);
  State.language = "en";
  same(compareDeclaredNotes("changed", { version_a: "1.3.0", version_b: "UNKNOWN", effective_version_b: "1.3.0" }), ["B declared as UNKNOWN"]);
  const html = DiffTable.table(compareLevels({ by_level: { 1: { added: [
    row("acme-build-utils", { version_b: "UNKNOWN", effective_version_b: "0.0.8", vulns_b: 1 }),
  ] } } }), "v1.1.0", "v1.2.0");
  assert.match(html, /aria-label="0\.0\.8 — acme-build-utils in SBOM v1\.2\.0"/);
  assert.match(html, /data-component="acme-build-utils">0\.0\.8<\/button><span class="diff-declared">Declared as UNKNOWN<\/span>/);
});
