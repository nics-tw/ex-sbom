// SPDX-License-Identifier: MIT
// Component details content: value formatting, advisory Markdown (with hostile
// input for every construct), finding rows, remediation lines, paths and the
// import preview's details, rendered against a small fake DOM.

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
    ;globalThis.__test = { i18n, formatPercent, formatCvss, _renderMarkdown, detailsHtml, detailsErrorHtml,
      pathsHtml, remediationHtml, previewDetails };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return app;
}

// Every tag in rendered Markdown comes from the parser: known names, known
// attributes, and only http(s) link targets.
function assertOnlyParserMarkup(html) {
  const allowed = new Set(["p", "h5", "ul", "ol", "li", "blockquote", "pre", "code", "strong", "em", "a"]);
  for (const [, name, attrs] of html.matchAll(/<\/?([a-zA-Z0-9]+)([^>]*)>/g)) {
    assert.ok(allowed.has(name), `unexpected tag <${name}> in ${html}`);
    for (const [, attr, value] of attrs.matchAll(/\s([a-zA-Z-]+)="([^"]*)"/g)) {
      assert.ok(["class", "href", "target", "rel", "start"].includes(attr), `unexpected attribute ${attr} in ${html}`);
      if (attr === "href") assert.match(value, /^https?:\/\//i, html);
      if (attr === "start") assert.match(value, /^\d+$/, html);
    }
    assert.doesNotMatch(attrs.replace(/\s[a-zA-Z-]+="[^"]*"/g, ""), /\S/, `stray attribute text in ${html}`);
  }
}

test("percentages: two decimals, 0 is a value, tiny values, lower bounds rounded down, missing and invalid input", () => {
  const { formatPercent } = makeApp();
  assert.equal(formatPercent(0), "0.00%");
  assert.equal(formatPercent("0"), "0.00%");
  assert.equal(formatPercent(0.000001), "< 0.01%");
  assert.equal(formatPercent(0.00005), "0.01%");
  assert.equal(formatPercent(0.0035), "0.35%");
  assert.equal(formatPercent("0.2061"), "20.61%");
  assert.equal(formatPercent(0.421), "42.10%");
  assert.equal(formatPercent(1), "100.00%");
  assert.equal(formatPercent(0.0999999, { lowerBound: true }), "9.99%");
  assert.equal(formatPercent(0.000001, { lowerBound: true }), "0.00%");
  assert.equal(formatPercent(1, { lowerBound: true }), "100.00%");
  for (const missing of [undefined, null, "", "  ", "abc", "0.5x", NaN, Infinity, true, {}, -0.1, 1.5]) {
    assert.equal(formatPercent(missing), null, String(missing));
  }
});

test("CVSS keeps one decimal, 0.0 is a value, missing and invalid input is null", () => {
  const { formatCvss } = makeApp();
  assert.equal(formatCvss("9.8"), "9.8");
  assert.equal(formatCvss(7), "7.0");
  assert.equal(formatCvss("0.0"), "0.0");
  assert.equal(formatCvss(0), "0.0");
  for (const missing of [undefined, null, "", "n/a", 10.5, -1, false]) assert.equal(formatCvss(missing), null, String(missing));
});

test("Markdown: fence language tag dropped, code lines kept as written, lists as list elements, headings at body level", () => {
  const { _renderMarkdown } = makeApp();
  const code = _renderMarkdown("Intro\n```js\nconst a = 1;\nconst b = 2;\n\nrun(a, b);\n```\nAfter");
  assert.match(code, /<pre class="md-pre"><code>const a = 1;\nconst b = 2;\n\nrun\(a, b\);<\/code><\/pre>/);
  assert.doesNotMatch(code, />js\n|<p>[^<]*const/);
  assert.equal((code.match(/<pre/g) || []).length, 1);

  const lists = _renderMarkdown("- one\n- two\n  continued\n\n3. three\n4. four");
  assert.match(lists, /<ul class="md-list"><li class="md-li">one<\/li><li class="md-li">two\ncontinued<\/li><\/ul>/);
  assert.match(lists, /<ol class="md-list" start="3"><li class="md-li">three<\/li><li class="md-li">four<\/li><\/ol>/);

  const headings = _renderMarkdown("# One\n### Three ###\n###### Six\nC# stays");
  assert.equal((headings.match(/<h5 class="md-heading">/g) || []).length, 3);
  assert.match(headings, /<h5 class="md-heading">Three<\/h5>/);
  assert.match(headings, /<p>C# stays<\/p>/);

  assert.match(_renderMarkdown("> quoted\n> more"), /<blockquote class="md-quote"><p>quoted\nmore<\/p><\/blockquote>/);
  assert.match(_renderMarkdown("| a | b |\n|---|---|"), /<pre class="md-pre"><code>\| a \| b \|\n\|---\|---\|<\/code><\/pre>/);
  assert.match(_renderMarkdown("Use `a*b*c` and *em*"), /<code class="md-code">a\*b\*c<\/code> and <em>em<\/em>/);
});

test("Markdown: the <details>/<summary> wrapper of GitHub advisories is not shown; its title becomes a heading", () => {
  const { _renderMarkdown } = makeApp();
  const html = _renderMarkdown("Before.\n\n<details>\n<summary>Original Source</summary>\n\n### Summary\nText with <attacker-host> kept.\n</details>\n\n---");
  assert.equal(html, '<p>Before.</p><h5 class="md-heading">Original Source</h5><h5 class="md-heading">Summary</h5><p>Text with &lt;attacker-host&gt; kept.</p>');
  // One line, attributes, upper case, emphasis tags inside the title.
  assert.equal(_renderMarkdown('<DETAILS open><summary><b>PoC</b></summary>\nbody\n</Details>'), '<h5 class="md-heading">PoC</h5><p>body</p>');
  // An empty title adds nothing; the title is text, never markup.
  assert.equal(_renderMarkdown("<details>\n<summary></summary>\nbody\n</details>"), "<p>body</p>");
  assert.equal(_renderMarkdown("<summary><img src=x onerror=alert(1)></summary>"), '<h5 class="md-heading">&lt;img src=x onerror=alert(1)&gt;</h5>');
  // Inside a paragraph or a code block the tags stay visible as text.
  assert.equal(_renderMarkdown("Use <details> to fold."), "<p>Use &lt;details&gt; to fold.</p>");
  assert.match(_renderMarkdown("```html\n<details>\n</details>\n```"), /<pre class="md-pre"><code>&lt;details&gt;\n&lt;\/details&gt;<\/code><\/pre>/);
});

test("Markdown: hostile input in every construct stays text", () => {
  const { _renderMarkdown } = makeApp();
  const payload = `<img src=x onerror=alert(1)><script>alert(2)</script>" onmouseover="alert(3)`;
  const cases = [
    `# ${payload}`,
    `- ${payload}\n- ok`,
    `1. ${payload}`,
    "```" + payload + "\n" + payload + "\n```",
    `> ${payload}`,
    `| ${payload} |`,
    `**${payload}** *${payload}* \`${payload}\``,
    `[${payload}](https://example.com/"onclick="alert(4))`,
    `[a](https://example.com "${payload}")`,
    `[x](javascript:alert(5)) [y](JAVASCRIPT:alert(6)) [z](data:text/html,${payload}) [w](//evil.example/)`,
    `[*a*](javascript:alert(7))`,
    `\u00000\u0000 \u0000 held \u00001\u0000`,
    `- [ok](https://example.com/*a*_b_) **[x](https://e.com/)**`,
    `${"*".repeat(200)} ${"_".repeat(200)} ${"[".repeat(200)}`,
  ];
  for (const md of cases) {
    const html = _renderMarkdown(md);
    assertOnlyParserMarkup(html);
    assert.doesNotMatch(html, /<(img|script|svg|iframe)/i, html);
    assert.doesNotMatch(html, /href="(?!https?:\/\/)/i, html);
    assert.doesNotMatch(html, /javascript:alert\([567]\)"/i, html);
    assert.doesNotMatch(html, /\u0000/, html);
  }
  // A link's address keeps emphasis markers as text (nothing is inserted into the attribute).
  assert.match(_renderMarkdown("[ok](https://example.com/*a*_b_)"), /href="https:\/\/example\.com\/\*a\*_b_"/);
});

const levVulns = [
  { id: "CVE-0000-0000", cvss_score: "0.0", epss: "0", lev: "0.000001" },
  { id: "CVE-2021-23337", cvss_score: "7.2", epss: "0.2061", epss_partial: true, lev: "0.421", lev_partial: true },
  { id: "CVE-2020-28500" },
  { cvss_score: "5.3", epss: "0.0214", lev: "0.056" },
];

test("finding rows: two lines with three aligned scores and designed wording for missing values", () => {
  const { detailsHtml } = makeApp("zh");
  const html = detailsHtml({ name: "lodash", version: "4.17.20", vulns: levVulns });
  assert.match(html, /<span class="cd-count">4 筆<\/span>/);
  assert.match(html, /CVE-0000-0000<\/span> <span class="severity-marker severity-none">無<\/span>/);
  assert.match(html, /CVSS<\/span> <span class="cd-score-value">0\.0</);
  assert.match(html, /EPSS<\/span> <span class="cd-score-value">0\.00%</);
  assert.match(html, /LEV<\/span> <span class="cd-score-value">&lt; 0\.01%</);
  assert.match(html, /EPSS<\/span> <span class="cd-score-value"><span class="cd-score-word">至少<\/span> 20\.61%</);
  assert.match(html, /LEV<\/span> <span class="cd-score-value"><span class="cd-score-word">至少<\/span> 42\.10%</);
  assert.match(html, /CVSS<\/span> <span class="cd-score-value cd-missing">無資料</);
  assert.match(html, /LEV<\/span> <span class="cd-score-value cd-missing">未取得或未驗證</);
  assert.match(html, /<span class="cd-vuln-id cd-missing">未提供編號<\/span>/);
  assert.match(html, /severity-unknown">未知/);
  assert.doesNotMatch(html, /undefined|null|NaN/);
});

test("LEV disabled at scan time: one note, no LEV cell; English uses the short LEV wording", () => {
  const zh = makeApp("zh");
  const disabled = zh.detailsHtml({ vulns: levVulns, lev_archive_status: "disabled" });
  assert.equal((disabled.match(/掃描時未啟用 LEV。/g) || []).length, 1);
  assert.doesNotMatch(disabled, />LEV</);
  const en = makeApp("en").detailsHtml({ vulns: [{ id: "CVE-2020-28500" }] });
  assert.match(en, /<span class="cd-count">1<\/span>/);
  assert.match(en, /CVSS<\/span> <span class="cd-score-value cd-missing">No data</);
  assert.match(en, /LEV<\/span> <span class="cd-score-value cd-missing">Unavailable</);
});

test("rows with the same identifier keep their own ids; sections only when present; the empty advisory sentence", () => {
  const { detailsHtml } = makeApp("zh");
  const html = detailsHtml({ vulns: [
    { id: "CVE-1", summary: "s", details: "d", suggest_fix_version: "1.2", other_fix_versions: "1.3, 1.4" },
    { id: "CVE-1", details: "only details" },
    { id: "CVE-1" },
  ] }, [], "drawer-");
  for (const i of [0, 1, 2]) {
    assert.match(html, new RegExp(`data-vuln-id="${i}" aria-controls="drawer-vuln-body-${i}"`));
    assert.equal((html.match(new RegExp(`id="drawer-vuln-body-${i}"`, "g")) || []).length, 1);
  }
  const bodies = html.split('class="cd-vuln-body hidden"').slice(1);
  assert.match(bodies[0], /摘要[\s\S]*詳細資訊[\s\S]*公告所列的候選修補版本[\s\S]*公告所列的其他候選版本/);
  assert.doesNotMatch(bodies[1], /摘要|候選/);
  assert.match(bodies[1], /aria-controls="drawer-vuln-details-1"[^>]*>顯示完整內容</);
  assert.match(bodies[2], /公告未提供說明。/);
  assert.doesNotMatch(bodies[2], /cd-block-heading/);
});

test("basic fields say 無資料 when missing; the empty list keeps its message", () => {
  const { detailsHtml } = makeApp("zh");
  const html = detailsHtml({ name: "ansi-regex", version: "5.0.0", licences: "", vulns: null });
  assert.match(html, /<p class="cd-info-value cd-missing">無資料<\/p>/);
  assert.match(html, /title="ansi-regex">ansi-regex</);
  assert.match(html, /<span class="cd-count">0 筆<\/span>/);
  assert.match(html, /此元件無已知漏洞。/);
});

test("paths: three shown, the rest behind 「顯示所有 N 條路徑」; a failed request shows its message and 「重試」", () => {
  const { pathsHtml, detailsHtml, detailsErrorHtml } = makeApp("zh");
  const paths = Array.from({ length: 5 }, (_, i) => ({ end: "ws", path: ["root", `mid-${i}`, "ws"] }));
  const html = pathsHtml(paths, "drawer-");
  assert.equal((html.match(/class="cd-path"/g) || []).length, 3);
  assert.equal((html.match(/class="cd-path hidden" data-extra-path/g) || []).length, 2);
  assert.match(html, /aria-controls="drawer-path-list" aria-expanded="false">顯示所有 5 條路徑</);
  assert.match(html, /ws（有漏洞）/);
  assert.doesNotMatch(pathsHtml(paths.slice(0, 3)), /toggle-paths/);
  assert.equal(pathsHtml([]), "");
  const failed = detailsHtml({ name: "lodash", vulns: [] }, [], "", { pathsFailed: true });
  assert.match(failed, /相依性漏洞路徑[\s\S]*無法載入相依性漏洞路徑，請再試一次。[\s\S]*data-action="retry-paths">重試</);
  assert.match(failed, /元件名稱/);
  assert.match(detailsErrorHtml(), /無法載入元件詳細資訊，請再試一次。[\s\S]*data-action="retry-details">重試</);

  // The service's own text replaces the sentence, escaped; 「重試」 stays.
  const service = detailsHtml({ name: "lodash", vulns: [] }, [], "", { pathsFailed: { text: "SBOM <b>not</b> found", key: "pathsLoadError" } });
  assert.match(service, /role="alert">SBOM &lt;b&gt;not&lt;\/b&gt; found<[\s\S]*data-action="retry-paths">重試</);
  assert.doesNotMatch(service, /<b>|無法載入相依性漏洞路徑/);
  const whole = detailsErrorHtml({ text: "component not found", key: "componentLoadError" });
  assert.match(whole, />component not found<[\s\S]*data-action="retry-details">重試</);
  assert.match(detailsErrorHtml({ text: "", key: "componentLoadError" }), /data-i18n="componentLoadError">無法載入元件詳細資訊，請再試一次。</);
});

test("remediation: designed lines, no 'undefined' for missing fields, a score's CVE only when it is another finding", () => {
  const { remediationHtml } = makeApp("zh");
  const base = {
    priority: "urgent", installed_confirmed: true, installed_version: "4.17.20", upgrade: "4.17.21",
    driver_id: "CVE-2021-23337", driver_kev_status: "listed", driver_kev_ids: ["CVE-2021-23337"],
    kev_status: "listed", kev_ids: ["CVE-2021-23337"], residual_kev: ["CVE-2025-13465"], covered: 3, total: 4,
    cvss: 7.2, epss: 0.2061, epss_partial: true, epss_cve: "CVE-2021-23337", lev: 0.421, lev_partial: true, lev_cve: "CVE-9",
  };
  const html = remediationHtml({ name: "lodash", version: "4.17.20", remediation: base });
  assert.match(html, /lodash · 4\.17\.20 → 4\.17\.21/);
  assert.match(html, /預計涵蓋 3\/4 筆弱點紀錄 · 尚未確認涵蓋的 KEV 弱點：CVE-2025-13465/);
  assert.match(html, /確認實際部署與曝險。驗測後匯入新版 SBOM，再複掃確認。/);
  assert.match(html, /決定順位的弱點：CVE-2021-23337 · 列入 CISA KEV</);
  assert.match(html, /CVSS: 7\.2 · EPSS: 至少 20\.61% · LEV: 至少 42\.10% \(CVE-9\) · <span class="cd-keep">已知遭利用（CISA KEV）<\/span>/);

  const sparse = remediationHtml({ name: "ini", remediation: { priority: "review", upgrade: "1.3.6", driver_kev_status: "unknown" } });
  assert.doesNotMatch(sparse, /undefined|null|NaN|預計涵蓋/);
  assert.match(sparse, /ini · 無資料 → 1\.3\.6/);
  assert.match(sparse, /CVSS: 無可用資料 · EPSS: 無可用資料 · LEV: 無可用資料 · 綜合利用指標: 無可用資料/);
  assert.match(sparse, /<p class="cd-line cd-note">KEV 未知<\/p>/);

  const en = makeApp("en").remediationHtml({ name: "lodash", version: "1", remediation: base });
  assert.match(en, /Confirm actual deployment and exposure\. Test the upgrade/);
});

test("import preview details: advisory candidates without component info render instead of failing", () => {
  const { previewDetails, detailsHtml } = makeApp("zh");
  const details = previewDetails("widget", {}, { widget: [{ suggest_fix_version: "v1.2.4", other_fix_versions: "" }] }, {});
  assert.equal(details.vulns.length, 1);
  assert.match(detailsHtml({ name: "widget", ...details }), /未提供編號[\s\S]*v1\.2\.4/);
  const merged = previewDetails("w", { w: { name: "w", vulns: [{ id: "GO-1" }] } }, { w: [{ suggest_fix_version: "1.0" }] }, { w: { priority: "review" } });
  assert.deepEqual({ ...merged.vulns[0] }, { id: "GO-1", suggest_fix_version: "1.0" });
  assert.equal(merged.remediation.priority, "review");
  assert.deepEqual([...previewDetails("none", { none: { vulns: null } }).vulns], []);
});
