// SPDX-License-Identifier: MIT
// Components the service did not query for vulnerabilities: which statuses
// count as not queried, the reason sentences, the component details, and the
// import preview's summary card, notice and severity counts.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp(language = "en") {
  const sandbox = {
    document: { addEventListener() {}, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
    setTimeout() {}, clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { i18n, t, isUnqueried, queryReasonKey, detailsHtml, previewQueryState, partialNoticeKey,
      previewSeverityTotals, SbomModal };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return app;
}

// Values from the sandbox come from another realm: compare as plain JSON.
const same = (actual, expected) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected);
const textOf = html => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

test("not_run and failed count as not queried; completed, missing and other values do not", () => {
  const { isUnqueried } = makeApp();
  assert.equal(isUnqueried({ query_status: "not_run" }), true);
  assert.equal(isUnqueried({ query_status: "failed" }), true);
  for (const component of [{ query_status: "completed" }, {}, { query_status: "" }, { query_status: "partial" }, { query_status: "NOT_RUN" }, null, undefined]) {
    assert.equal(isUnqueried(component), false, JSON.stringify(component));
  }
});

test("each query reason has its sentence; an unknown or missing reason gets the general one", () => {
  const zh = makeApp("zh");
  const expected = {
    missing_purl: "SBOM 未提供此元件的套件識別碼（purl），因此未查詢弱點。",
    invalid_purl: "此元件的套件識別碼（purl）格式無法解析，因此未查詢弱點。",
    unsupported_ecosystem: "此元件的套件類型不在可查詢弱點的生態系之內，因此未查詢弱點。",
    missing_version: "SBOM 未提供此元件的版本，因此未查詢弱點。",
    not_queried: "弱點查詢結果未包含此元件，因此未取得此元件的弱點資料。",
  };
  for (const [reason, sentence] of Object.entries(expected)) assert.equal(zh.t(zh.queryReasonKey(reason)), sentence, reason);
  for (const reason of [undefined, null, "", "toString", "something_new", 3]) {
    assert.equal(zh.queryReasonKey(reason), "queryReasonNotQueried", String(reason));
  }
  const en = makeApp("en");
  assert.equal(en.t(en.queryReasonKey("missing_purl")), "The SBOM has no package URL (purl) for this component, so it was not queried for vulnerabilities.");
});

test("details of a component that was not queried: the mark instead of the count, the reason, no remediation", () => {
  const { detailsHtml } = makeApp("zh");
  const html = detailsHtml({
    name: "internal-billing-module", version: "3.2.0", licences: "MIT", vulns: [],
    query_status: "not_run", query_reason: "missing_purl", remediation: { priority: "review" },
  });
  assert.match(html, /<span class="query-mark" data-i18n="queryNotQueried">未查詢<\/span>/);
  assert.match(html, /<div class="status-msg status-msg-info" data-i18n="queryReasonMissingPurl">SBOM 未提供此元件的套件識別碼（purl），因此未查詢弱點。<\/div>/);
  assert.doesNotMatch(html, /cd-count"|0 筆|此元件無已知漏洞|cd-remediation/);
  const unknownReason = detailsHtml({ name: "x", vulns: [], query_status: "not_run", query_reason: "later" });
  assert.match(textOf(unknownReason), /弱點查詢結果未包含此元件，因此未取得此元件的弱點資料。/);

  // A queried component is unchanged.
  const queried = detailsHtml({ name: "y", vulns: [], query_status: "completed" });
  assert.match(queried, /<span class="cd-count">0 筆<\/span>/);
  assert.match(queried, /此元件無已知漏洞。/);
  assert.doesNotMatch(queried, /query-mark/);
  assert.match(detailsHtml({ name: "z", vulns: [], remediation: { priority: "review" } }), /cd-remediation/);
});

test("the preview's query state: partial with the components not queried, nothing queried, completed or absent", () => {
  const { previewQueryState } = makeApp();
  const info = {
    lodash: { query_status: "completed", vuln_number: 2 },
    internal: { query_status: "not_run", query_reason: "missing_purl" },
    legacy: {},
  };
  same(previewQueryState({ ComponentInfo: info, report_source: { query_status: "partial" } }), { status: "partial", unqueried: ["internal"] });
  same(previewQueryState({ ComponentInfo: info, report_source: { query_status: "not_run" } }), { status: "not_run", unqueried: ["internal"] });
  same(previewQueryState({ ComponentInfo: info, report_source: { query_status: "failed" } }), { status: "not_run", unqueried: ["internal"] });
  same(previewQueryState({ ComponentInfo: info, report_source: { query_status: "completed" } }), { status: "completed", unqueried: ["internal"] });
  same(previewQueryState({ ComponentInfo: info }), { status: "completed", unqueried: ["internal"] });
  same(previewQueryState(undefined), { status: "completed", unqueried: [] });
});

test("the partial notice counts the components not queried, singular in English, and is absent without any", () => {
  const card = (app, unqueried, status = "partial") => textOf(app.SbomModal._summaryHtml({ component_count: 3, vuln_count: 1 }, {}, { status, unqueried }));
  const en = makeApp("en");
  assert.equal(en.partialNoticeKey(1), "uploadQueryPartialOne");
  assert.equal(en.partialNoticeKey(2), "uploadQueryPartial");
  assert.match(card(en, ["a"]), /1 component was not queried for vulnerabilities\. It is marked Not queried in the list, and the counts above do not include it\./);
  assert.match(card(en, ["a", "b"]), /2 components were not queried for vulnerabilities\. They are marked Not queried in the list, and the counts above do not include them\./);
  assert.doesNotMatch(card(en, []), /not queried/i);
  assert.doesNotMatch(card(en, ["a"], "completed"), /not queried/i);
  const zh = makeApp("zh");
  assert.match(card(zh, ["a"]), /1 個元件未查詢弱點，已在清單中標示「未查詢」；上方的弱點數量不含這些元件。/);
  assert.match(card(zh, ["a", "b"]), /2 個元件未查詢弱點/);
});

test("nothing queried: 「弱點數量：未查詢」, no severity counts, and the warning", () => {
  const zh = makeApp("zh");
  const html = zh.SbomModal._summaryHtml({ component_count: 2, vuln_count: 0 }, {}, { status: "not_run", unqueried: ["a", "b"] });
  assert.match(textOf(html), /元件數量：2 弱點數量：未查詢/);
  assert.doesNotMatch(html, /sbom-severity|弱點數量：0/);
  assert.match(html, /class="status-msg status-msg-warning sbom-query-notice"><span data-i18n="uploadQueryNotRun">無法查詢任何元件的弱點，弱點數量不代表沒有漏洞。仍可建立此版本。<\/span>/);
  const en = makeApp("en");
  assert.match(textOf(en.SbomModal._summaryHtml({ component_count: 2 }, {}, { status: "not_run", unqueried: [] })),
    /Components: 2 Vulnerabilities: not queried No component could be queried for vulnerabilities, so the counts do not mean there are none\. You can still save this version\./);
});

test("the summary uses the service's severity counts and falls back to counting the listed findings", () => {
  const { previewSeverityTotals, SbomModal } = makeApp();
  const info = { a: { vulns: [{ cvss_score: 9.8 }, { cvss_score: 0 }, {}] } };
  same(previewSeverityTotals({ severity_counts: { critical: 4, high: 3, medium: 2, low: 1, none: 0, unknown: 5 } }, info),
    { Critical: 4, High: 3, Medium: 2, Low: 1, None: 0, Unknown: 5 });
  same(previewSeverityTotals({ severity_counts: { critical: 1 } }, info), { Critical: 1, High: 0, Medium: 0, Low: 0, None: 0, Unknown: 0 });
  same(previewSeverityTotals({}, info), { Critical: 1, High: 0, Medium: 0, Low: 0, None: 1, Unknown: 1 });
  same(previewSeverityTotals(undefined, info), { Critical: 1, High: 0, Medium: 0, Low: 0, None: 1, Unknown: 1 });
  assert.match(textOf(SbomModal._summaryHtml({ component_count: 1, vuln_count: 15, severity_counts: { critical: 4, high: 3, medium: 2, low: 1, none: 0, unknown: 5 } }, info)),
    /Critical 4 High 3 Medium 2 Low 1 None 0 Unknown 5/);
});
