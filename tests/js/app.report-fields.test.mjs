// SPDX-License-Identifier: MIT
// Fields the service reports about a component and a file: the version
// actually used (effective_version) in the component details, malicious-package
// advisories (remediation.malicious, MAL- ids) and the import preview's notices
// about how the file was read (spec_downgraded, has_dependency_info).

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
    ;globalThis.__test = { i18n, detailsHtml, remediationHtml, maliciousId, shownVersion, declaredPlaceholder,
      previewDetails, previewComponent, previewTitleParts, drawerTitleParts, previewSourceNotices, SbomModal };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return app;
}

const same = (actual, expected) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected);
const textOf = html => html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
// The version field of the basic fields.
const versionItem = html => html.match(/<div class="cd-info-item">\s*<h3 class="cd-info-label">(?:版本|Version)<\/h3>[\s\S]*?<\/div>/)[0];

test("version actually used: the field and the note 「宣告為 …」; unchanged without effective_version", () => {
  const zh = makeApp("zh");
  const used = versionItem(zh.detailsHtml({ name: "acme-build-utils", version: "UNKNOWN", effective_version: "0.0.8", vulns: [] }));
  assert.match(used, /<p class="cd-info-value" title="0\.0\.8">0\.0\.8<\/p>/);
  assert.match(used, /<p class="cd-info-note" data-i18n="declaredVersion" data-i18n-args="\[&quot;UNKNOWN&quot;\]">宣告為 UNKNOWN<\/p>/);
  assert.match(versionItem(makeApp("en").detailsHtml({ version: "*", effective_version: "2.1.0", vulns: [] })), /Declared as \*/);

  const plain = versionItem(zh.detailsHtml({ name: "lodash", version: "4.17.21", vulns: [] }));
  assert.match(plain, /title="4\.17\.21">4\.17\.21<\/p>/);
  assert.doesNotMatch(plain, /cd-info-note/);
  // Nothing declared: the used version without a note; neither: 無資料.
  assert.doesNotMatch(versionItem(zh.detailsHtml({ version: "", effective_version: "1.0.0", vulns: [] })), /cd-info-note/);
  assert.match(versionItem(zh.detailsHtml({ vulns: [] })), /cd-missing">無資料/);

  assert.equal(zh.shownVersion({ version: "UNKNOWN", effective_version: "0.0.8" }), "0.0.8");
  assert.equal(zh.shownVersion({ version: "1.0" }), "1.0");
  assert.equal(zh.shownVersion(null), "");
  assert.equal(zh.declaredPlaceholder({ version: "UNKNOWN", effective_version: "0.0.8" }), "UNKNOWN");
  assert.equal(zh.declaredPlaceholder({ version: "1.0", effective_version: "1.0" }), "");
  assert.equal(zh.declaredPlaceholder({ version: "1.0" }), "");
});

test("version actually used from the import preview: passed through to the details and the title", () => {
  const zh = makeApp("zh");
  const compInfo = { "acme@x": { name: "acme-build-utils", version: "UNKNOWN", effective_version: "0.0.8", vuln_number: 0, licences: "MIT" } };
  const details = zh.previewDetails("acme@x", compInfo, {}, {});
  const comp = zh.previewComponent("acme@x", details, { report_source: {} });
  assert.equal(comp.effective_version, "0.0.8");
  assert.equal(comp.version, "UNKNOWN");
  assert.match(versionItem(zh.detailsHtml(comp)), /0\.0\.8<\/p>\s*<p class="cd-info-note"[^>]*>宣告為 UNKNOWN/);
  assert.equal(zh.previewTitleParts(comp.name, "bom.json", zh.shownVersion(details)).join(""), "元件詳細資訊：acme-build-utils（預覽：bom.json · 0.0.8）");
  assert.equal(zh.drawerTitleParts("acme-build-utils", "v1.2.0", zh.shownVersion(comp)).join(""), "元件詳細資訊：acme-build-utils（版本：v1.2.0 · 0.0.8）");
  // Without the field the preview shows the declared version as before.
  const plain = zh.previewComponent("lodash", { name: "lodash", version: "4.17.21" }, {});
  assert.equal(plain.effective_version, undefined);
  assert.equal(zh.shownVersion(plain), "4.17.21");
});

const maliciousRemediation = {
  priority: "urgent", driver_id: "MAL-2025-41190", installed_version: "", installed_confirmed: false,
  kev_status: "unknown", driver_kev_status: "unknown", malicious: true, lev_disabled: false,
};

test("priority label: the scale is decorative, the heading names the level, only the top level is marked", () => {
  const label = (lang, priority) => makeApp(lang).remediationHtml({ name: "lodash", vulns: [], remediation: { ...maliciousRemediation, malicious: false, priority } }).match(/<h3 id="remediation-action".*?<\/h3>/s)[0];
  for (const [priority, zh, en, filled] of [
    ["urgent", "最優先", "Top priority", 4], ["elevated", "優先", "Second priority", 3], ["attention", "次優先", "Third priority", 2],
    ["review", "資料不足", "Not enough data", 0], ["routine", "低於門檻", "Below thresholds", 1],
  ]) {
    const rank = { urgent: 1, elevated: 2, attention: 3, review: 4, routine: 5 }[priority];
    const html = label("zh", priority);
    assert.match(html, new RegExp(`aria-label="處理等級：${zh}，5 級中的第 ${rank} 級"><span class="remediation-scale" aria-hidden="true">`));
    assert.match(label("en", priority), new RegExp(`aria-label="Priority: ${en}, level ${rank} of 5".*</span>${en}</h3>`));
    assert.equal(html.match(/remediation-cell-filled/g)?.length ?? 0, filled);
    assert.equal(html.includes("remediation-no-data"), priority === "review");
    assert.equal(html.includes("remediation-label-top"), priority === "urgent");
  }
  assert.match(label("zh", "unheard-of"), /資料不足/);
});

test("malicious remediation: the mark row with the advisory, the single confirm sentence, 「· 惡意套件」 after the deciding finding", () => {
  const zh = makeApp("zh");
  const comp = { name: "event-stream", version: "3.3.6", vulns: [{ id: "MAL-2025-41190" }], remediation: maliciousRemediation };
  const html = zh.remediationHtml(comp);
  assert.match(html, /<p class="cd-malicious"><span class="malicious-mark" data-i18n="maliciousPackage">惡意套件<\/span> <span class="cd-malicious-id">MAL-2025-41190<\/span><\/p>/);
  // The mark row sits right under the priority label.
  assert.match(html, /最優先<\/h3>\s*<p class="cd-malicious">/);
  const text = textOf(html);
  assert.match(text, /處理方式 此版本經公告含有惡意程式碼。請停止使用並移除，改用未受影響的版本或其他套件，並檢查曾安裝此版本的環境是否受到影響。 為什麼列為這個順位？/);
  assert.match(text, /決定順位的弱點：MAL-2025-41190 · 惡意套件/);
  assert.match(text, /event-stream · 3\.3\.6 · 無已驗證版本/);

  // elevated (installed version not confirmed): the next label, the mark as usual.
  const elevated = zh.remediationHtml({ ...comp, remediation: { ...maliciousRemediation, priority: "elevated" } });
  assert.match(elevated, /<\/span>優先<\/h3>\s*<p class="cd-malicious">/);
  // The malicious advisory is an alias of another finding; another finding decides.
  const alias = zh.remediationHtml({
    name: "x", vulns: [{ id: "GHSA-aaaa", aliases: ["MAL-2024-7"] }, { id: "CVE-2024-1" }],
    remediation: { ...maliciousRemediation, driver_id: "CVE-2024-1" },
  });
  assert.match(alias, /cd-malicious-id">MAL-2024-7</);
  assert.doesNotMatch(textOf(alias), /CVE-2024-1 · 惡意套件/);

  const en = makeApp("en").remediationHtml(comp);
  assert.match(textOf(en), /What to do This version is reported to contain malicious code\. Stop using it and remove it, switch to an unaffected version or another package, and check the systems where it was installed\./);
  assert.match(en, /Top priority<\/h3>/);
  assert.match(textOf(en), /Malicious package MAL-2025-41190/);
});

test("non-malicious remediation is unchanged: no mark, sentences from the priority", () => {
  const zh = makeApp("zh");
  const html = zh.remediationHtml({ name: "lodash", version: "4.17.20", vulns: [{ id: "CVE-2021-23337" }],
    remediation: { ...maliciousRemediation, driver_id: "CVE-2021-23337", malicious: false, upgrade: "4.17.21" } });
  assert.doesNotMatch(html, /malicious|惡意套件/);
  assert.match(textOf(html), /確認實際部署與曝險。驗測後匯入新版 SBOM/);
});

test("MAL- findings: detected in the id and in the aliases; the mark sits right of the id in the row", () => {
  const zh = makeApp("zh");
  assert.equal(zh.maliciousId({ id: "MAL-2025-41190" }), "MAL-2025-41190");
  assert.equal(zh.maliciousId({ id: "GHSA-x", aliases: ["CVE-1", "MAL-2024-7"] }), "MAL-2024-7");
  for (const vuln of [{ id: "CVE-2024-1" }, { id: "mal-1" }, { id: "X-MAL-1" }, { aliases: null }, {}, null]) {
    assert.equal(zh.maliciousId(vuln), "", JSON.stringify(vuln));
  }
  const html = zh.detailsHtml({ name: "event-stream", vulns: [{ id: "MAL-2025-41190" }, { id: "GHSA-y", aliases: ["MAL-1"] }, { id: "CVE-2024-2" }] });
  const rows = html.split('<div class="cd-vuln">').slice(1);
  assert.match(rows[0], /<span class="cd-vuln-ident"><span class="cd-vuln-id">MAL-2025-41190<\/span> <span class="malicious-mark" data-i18n="maliciousPackage">惡意套件<\/span><\/span>/);
  assert.match(rows[1], /cd-vuln-id">GHSA-y<\/span> <span class="malicious-mark"/);
  assert.doesNotMatch(rows[2], /malicious-mark|cd-vuln-ident/);
});

test("preview notices: older CycloneDX version and no dependency relations, absent otherwise", () => {
  const app = makeApp();
  same(app.previewSourceNotices({ report_source: { spec_downgraded: true, specification: "CycloneDX 1.8", effective_specification: "CycloneDX 1.7", has_dependency_info: false } }), [
    { id: "sbom-spec-notice", key: "specDowngraded", args: ["CycloneDX 1.8", "CycloneDX 1.7"] },
    { id: "sbom-dependency-notice", key: "noDependencyInfo", args: [] },
  ]);
  same(app.previewSourceNotices({ report_source: { specification: "CycloneDX 1.6", has_dependency_info: true } }), []);
  // A missing has_dependency_info says nothing (older service).
  same(app.previewSourceNotices({ report_source: {} }), []);
  same(app.previewSourceNotices(undefined), []);
});

test("preview notices in order: older CycloneDX version, query notice, no dependency relations; both languages", () => {
  const card = (app, query, bom) => app.SbomModal._summaryHtml({ component_count: 3, vuln_count: 1 }, {}, query, app.previewSourceNotices(bom));
  const bom = { report_source: { spec_downgraded: true, specification: "CycloneDX 1.8", effective_specification: "CycloneDX 1.7", has_dependency_info: false } };
  const zh = makeApp("zh");
  const html = card(zh, { status: "partial", unqueried: ["a"] }, bom);
  const order = [...html.matchAll(/<p id="(sbom-[a-z-]+notice)"/g)].map(m => m[1]);
  same(order, ["sbom-spec-notice", "sbom-query-notice", "sbom-dependency-notice"]);
  assert.ok(html.indexOf("sbom-summary") < html.indexOf("sbom-spec-notice"), "the notices follow the counts card");
  assert.match(html, /<p id="sbom-spec-notice" class="status-msg status-msg-info sbom-source-notice"><span data-i18n="specDowngraded" data-i18n-args="\[&quot;CycloneDX 1\.8&quot;,&quot;CycloneDX 1\.7&quot;\]">此檔案宣告為 CycloneDX 1\.8，已依 CycloneDX 1\.7 讀取；CycloneDX 1\.7 之後新增的欄位未讀取。<\/span><\/p>/);
  assert.match(html, /<p id="sbom-dependency-notice" class="status-msg status-msg-info sbom-source-notice"><span data-i18n="noDependencyInfo">此 SBOM 未提供相依關係，所有元件皆列為直接使用之元件。<\/span><\/p>/);
  // With the warning of nothing queried the order is the same.
  const notRun = card(zh, { status: "not_run", unqueried: [] }, bom);
  same([...notRun.matchAll(/<p id="(sbom-[a-z-]+notice)"/g)].map(m => m[1]), ["sbom-spec-notice", "sbom-query-notice", "sbom-dependency-notice"]);
  const en = textOf(card(makeApp("en"), { status: "completed", unqueried: [] }, bom));
  assert.match(en, /This file declares CycloneDX 1\.8 and was read as CycloneDX 1\.7; fields added after CycloneDX 1\.7 were not read\. This SBOM has no dependency relationships, so all components are listed as directly used\.$/);
  // Without the fields nothing is added.
  assert.doesNotMatch(card(zh, { status: "completed", unqueried: [] }, { report_source: { has_dependency_info: true } }), /sbom-source-notice/);
});
