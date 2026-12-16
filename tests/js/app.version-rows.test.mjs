// SPDX-License-Identifier: MIT
// Version history rows: the 「⋯」 menu (content, placement), downloading a report
// from a row, and the rename and delete dialogs (messages, busy state, focus,
// what the list and the card show afterwards), run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp(language = "en") {
  const elements = new Map();
  const focus = { id: null };
  function makeElement(id = null) {
    const classes = new Set();
    const listeners = new Map();
    let html = "";
    const el = {
      id, dataset: {}, style: {}, textContent: "", value: "",
      children: [], hidden: false, disabled: false, open: false, attributes: {},
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return this.attributes[name] ?? null; },
      removeAttribute(name) { delete this.attributes[name]; },
      focus() { focus.id = this.id; },
      showModal() { this.open = true; },
      close() { this.open = false; },
      classList: {
        add(...names) { names.forEach(n => classes.add(n)); },
        remove(...names) { names.forEach(n => classes.delete(n)); },
        contains(name) { return classes.has(name); },
        toggle(name, force) { const on = force ?? !classes.has(name); if (on) classes.add(name); else classes.delete(name); return on; },
      },
      get innerHTML() { return html; },
      set innerHTML(value) { html = String(value); this.parts = new Map(); },
      parts: new Map(),
      appendChild(child) { this.children.push(child); return child; },
      addEventListener(type, listener) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(listener);
      },
      async fire(type, event = {}) {
        for (const listener of listeners.get(type) ?? []) await listener({ preventDefault() {}, ...event });
      },
      // Buttons written into innerHTML, found by class; each class is parsed once
      // per innerHTML, so listeners added by the app stay on the same objects.
      querySelectorAll(selector) {
        if (!selector.startsWith(".")) return [];
        const name = selector.slice(1);
        if (!this.parts.has(name)) {
          this.parts.set(name, [...html.matchAll(/<button\b([^>]*)>/g)]
            .filter(([, attrs]) => (attrs.match(/class="([^"]*)"/)?.[1] ?? "").split(" ").includes(name))
            .map(([, attrs]) => {
              const button = makeElement(attrs.match(/ id="([^"]*)"/)?.[1] ?? null);
              for (const [, key, value] of attrs.matchAll(/data-([\w-]+)="([^"]*)"/g)) button.dataset[key] = value;
              for (const [, key, value] of attrs.matchAll(/(aria-[\w-]+)="([^"]*)"/g)) button.attributes[key] = value;
              if (button.dataset.menu) elements.set(button.dataset.menu, makeElement(button.dataset.menu));
              return button;
            }));
        }
        return this.parts.get(name);
      },
      querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; },
    };
    return el;
  }
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, removeEventListener() {}, getElementById, createElement: () => makeElement(), body: makeElement(), querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, Project, Api, Sbom, VersionHistory, i18n, menuPlacement,
      versionRowMenuHtml, versionRenameErrorKey, versionDeleteErrorKey, historyNoticeHtml };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  app.VersionHistory.bind();
  return { ...app, getElementById, focus };
}

const apiError = status => Object.assign(new Error("backend text"), { status });
// A failed response whose body carries the service's own text (as Api._json throws it).
const serviceError = (status, text) => Object.assign(new Error(text), { status, serviceText: text });
const version = name => ({ version: name, created_at: "2026-12-04T10:48:15Z" });
const flush = () => new Promise(resolve => setImmediate(resolve));

function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

// Loads project A with the given versions into the version history.
async function loadHistory(app, names) {
  app.State.projectID = "A";
  app.Project._selectedID = "A";
  app.Api.listVersions = async () => ({ data: names.map(version) });
  await app.VersionHistory.load();
  return app.getElementById("version-history-list");
}

// Opens row `index`'s 「⋯」 menu and chooses `action`; returns the row's button.
function choose(app, index, action) {
  const list = app.getElementById("version-history-list");
  const button = list.querySelectorAll(".version-menu-btn")[index];
  button.fire("click");
  app.getElementById(button.dataset.menu).fire("click", {
    target: { closest: () => ({ dataset: { action }, getAttribute: () => null }) },
  });
  return button;
}

test("the row menu lists 下載 PDF 報告, 重新命名 and 刪除 below a separator, without icons", () => {
  const { versionRowMenuHtml } = makeApp("zh");
  const html = versionRowMenuHtml({});
  const items = [...html.matchAll(/data-action="(\w+)"/g)].map(m => m[1]);
  assert.deepEqual(items, ["download", "rename", "delete"]);
  assert.ok(html.indexOf('role="separator"') > html.indexOf('data-action="rename"'));
  assert.ok(html.indexOf('role="separator"') < html.indexOf('data-action="delete"'));
  assert.doesNotMatch(html, /<svg/);
  assert.match(html, /data-action="delete" class="menu-item menu-item-danger"/);
  assert.match(html, />下載 PDF 報告</);
  assert.doesNotMatch(html, /aria-disabled/);
  const busy = versionRowMenuHtml({ downloadBusy: true });
  assert.match(busy, /data-action="download"[^>]*aria-disabled="true"/);
  assert.doesNotMatch(busy, /data-action="rename"[^>]*aria-disabled/);
});

test("the row menu lines up with the end of its 「⋯」 button, 4px below it", () => {
  const { menuPlacement } = makeApp();
  const viewport = { width: 1440, height: 1020 };
  const anchor = { left: 1339, right: 1375, top: 266, bottom: 302 };
  assert.equal(JSON.stringify(menuPlacement(anchor, { width: 210, height: 133 }, viewport, { gap: 4, align: "end" })),
    JSON.stringify({ top: 306, left: 1165, maxHeight: 706 }));
  // Near the bottom it opens above; near the start edge it stays inside the viewport.
  const low = menuPlacement({ ...anchor, top: 950, bottom: 986 }, { width: 210, height: 133 }, viewport, { gap: 4, align: "end" });
  assert.equal(low.top, 950 - 4 - 133);
  const start = menuPlacement({ left: 20, right: 56, top: 100, bottom: 136 }, { width: 210, height: 133 }, { width: 390, height: 800 }, { gap: 4, align: "end" });
  assert.equal(start.left, 8);
});

test("rows show 查看元件 and 「⋯」, with the created time and no visible actions header", async () => {
  const app = makeApp("zh");
  const list = await loadHistory(app, ["v1.2.0"]);
  const html = list.innerHTML;
  assert.match(html, /class="history-created">\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}</);
  assert.match(html, /<span class="site-visually-hidden">操作<\/span>/);
  assert.match(html, /aria-label="更多操作「v1\.2\.0」"/);
  assert.match(html, /aria-controls="version-menu-0"/);
  assert.doesNotMatch(html, /version-rename-btn|version-delete-btn|>重新命名<|>刪除</);
  const button = list.querySelectorAll(".version-menu-btn")[0];
  assert.equal(button.getAttribute("aria-haspopup"), "menu");
  assert.equal(button.getAttribute("aria-expanded"), "false");
});

test("failed renames and deletes map to the designed messages", () => {
  const { versionRenameErrorKey, versionDeleteErrorKey } = makeApp();
  assert.equal(versionRenameErrorKey(apiError(409)), "versionNameTaken");
  assert.equal(versionRenameErrorKey(apiError(404)), "versionNotFound");
  assert.equal(versionRenameErrorKey(apiError(500)), "versionRenameFailed");
  assert.equal(versionRenameErrorKey(new Error("network")), "versionRenameFailed");
  assert.equal(versionDeleteErrorKey(apiError(404)), "versionDeleteNotFound");
  assert.equal(versionDeleteErrorKey(apiError(500)), "versionDeleteFailed");
});

test("rename: blank and duplicate names stay in the dialog with the field marked", async () => {
  const app = makeApp("zh");
  await loadHistory(app, ["v1.2.0", "v1.1.0"]);
  const calls = [];
  app.Api.renameSBOM = async (...args) => { calls.push(args); throw apiError(409); };
  choose(app, 1, "rename");
  const dialog = app.getElementById("version-rename-dialog");
  const input = app.getElementById("version-rename-input");
  const error = app.getElementById("version-rename-error");
  assert.equal(dialog.open, true);
  assert.equal(input.value, "v1.1.0");
  assert.equal(app.focus.id, "version-rename-input");

  input.value = "   ";
  await app.getElementById("version-rename-form").fire("submit");
  assert.equal(calls.length, 0);
  assert.equal(error.textContent, "請輸入版本名稱。");
  assert.equal(input.getAttribute("aria-invalid"), "true");

  input.value = " v1.2.0 ";
  await app.getElementById("version-rename-form").fire("submit");
  assert.deepEqual(calls[0], ["A", "v1.1.0", "v1.2.0"]);
  assert.equal(error.textContent, "版本「v1.2.0」已存在，請改用其他版本名稱。");
  assert.equal(input.getAttribute("aria-invalid"), "true");
  assert.equal(app.focus.id, "version-rename-input");
  assert.equal(dialog.open, true);
  assert.equal(app.getElementById("version-rename-submit").disabled, false);
});

test("rename: busy while saving, then the row and an open tab change and focus goes to the row's 「⋯」", async () => {
  const app = makeApp();
  const list = await loadHistory(app, ["v1.2.0", "v1.1.0"]);
  const pending = deferred();
  app.Api.renameSBOM = () => pending.promise;
  const renamedTabs = [];
  app.Sbom.renameTab = (from, to) => renamedTabs.push([from, to]);
  choose(app, 1, "rename");
  app.getElementById("version-rename-input").value = "v1.1.1";
  const saving = app.getElementById("version-rename-form").fire("submit");
  const submit = app.getElementById("version-rename-submit");
  assert.equal(app.getElementById("version-rename-dialog").getAttribute("aria-busy"), "true");
  assert.equal(submit.classList.contains("control-busy"), true);
  pending.resolve({ data: { version: "v1.1.1" } });
  await saving;
  assert.equal(app.getElementById("version-rename-dialog").open, false);
  assert.deepEqual(renamedTabs, [["v1.1.0", "v1.1.1"]]);
  assert.match(list.innerHTML, /history-version">v1\.1\.1</);
  assert.equal(app.focus.id, "version-menu-btn-1");
});

test("rename: a version that no longer exists disables 重新命名 and reloads the list on closing", async () => {
  const app = makeApp("zh");
  await loadHistory(app, ["v1.2.0"]);
  app.Api.renameSBOM = async () => { throw apiError(404); };
  choose(app, 0, "rename");
  app.getElementById("version-rename-input").value = "v9";
  await app.getElementById("version-rename-form").fire("submit");
  assert.equal(app.getElementById("version-rename-error").textContent, "找不到此版本，可能已被刪除。請重新載入版本清單。");
  assert.equal(app.getElementById("version-rename-submit").disabled, true);
  assert.equal(app.focus.id, "version-rename-cancel");
  let reloads = 0;
  app.Api.listVersions = async () => { reloads++; return { data: [] }; };
  await app.getElementById("version-rename-dialog").fire("click", { target: { closest: () => ({}) } });
  await flush();
  assert.equal(app.getElementById("version-rename-dialog").open, false);
  assert.equal(reloads, 1);
  assert.equal(app.focus.id, "version-history-heading");
});

test("delete: starts on 取消, removes the row, its open tab and one from the count", async () => {
  const app = makeApp("zh");
  const list = await loadHistory(app, ["v1.2.0", "v1.1.0"]);
  const removed = [];
  app.Sbom.removeTab = name => removed.push(name);
  app.Api.deleteSBOM = async () => ({});
  choose(app, 0, "delete");
  assert.equal(app.getElementById("version-delete-dialog").open, true);
  assert.equal(app.getElementById("version-delete-text").textContent, "確定要刪除版本「v1.2.0」？");
  assert.equal(app.focus.id, "version-delete-cancel");
  await app.getElementById("version-delete-submit").fire("click");
  assert.equal(app.getElementById("version-delete-dialog").open, false);
  assert.deepEqual(removed, ["v1.2.0"]);
  assert.doesNotMatch(list.innerHTML, /v1\.2\.0/);
  assert.equal(app.getElementById("version-history-count").textContent, "共 1 個版本");

  // Deleting the last one leaves the empty state; the count goes away.
  choose(app, 0, "delete");
  await app.getElementById("version-delete-submit").fire("click");
  assert.match(list.innerHTML, /尚無版本，請先匯入 SBOM。/);
  assert.equal(app.getElementById("version-history-count").hidden, true);
});

test("delete: a failure closes the dialog and the card offers 重新載入", async () => {
  const app = makeApp("zh");
  const list = await loadHistory(app, ["v1.2.0"]);
  app.Api.deleteSBOM = async () => { throw apiError(404); };
  choose(app, 0, "delete");
  await app.getElementById("version-delete-submit").fire("click");
  const notice = app.getElementById("version-history-notice");
  assert.equal(app.getElementById("version-delete-dialog").open, false);
  assert.match(notice.innerHTML, /role="alert"><span data-i18n="versionDeleteNotFound">無法刪除版本：找不到此版本，可能已被刪除。請重新載入版本清單。</);
  assert.match(list.innerHTML, /v1\.2\.0/);
  const reload = notice.querySelector(".history-reload");
  assert.ok(reload);
  let reloads = 0;
  app.Api.listVersions = async () => { reloads++; return { data: [] }; };
  await reload.fire("click");
  await flush();
  assert.equal(reloads, 1);
  assert.equal(notice.innerHTML, "");

  await loadHistory(app, ["v1.2.0"]);
  app.Api.deleteSBOM = async () => { throw apiError(500); };
  choose(app, 0, "delete");
  await app.getElementById("version-delete-submit").fire("click");
  assert.match(notice.innerHTML, /無法刪除版本，請再試一次。/);
  assert.doesNotMatch(notice.innerHTML, /backend text/);
});

test("the service's own text shows in the rename dialog and the card, escaped and kept across a language change", async () => {
  const app = makeApp("zh");
  const list = await loadHistory(app, ["v1.2.0", "v1.1.0"]);
  app.Api.renameSBOM = async () => { throw serviceError(409, "版本「v1.1.0」已存在"); };
  choose(app, 0, "rename");
  app.getElementById("version-rename-input").value = "v1.1.0";
  await app.getElementById("version-rename-form").fire("submit");
  await flush();
  const error = app.getElementById("version-rename-error");
  assert.equal(error.textContent, "版本「v1.1.0」已存在");
  assert.equal(error.dataset.i18n, undefined);
  assert.equal(app.getElementById("version-rename-input").attributes["aria-invalid"], "true");
  assert.equal(app.focus.id, "version-rename-input");
  app.getElementById("version-rename-dialog").fire("click", { target: { closest: () => ({}) } });

  app.Api.deleteSBOM = async () => { throw serviceError(404, "SBOM <b>not</b> found"); };
  choose(app, 0, "delete");
  await app.getElementById("version-delete-submit").fire("click");
  const notice = app.getElementById("version-history-notice");
  assert.match(notice.innerHTML, /role="alert"><span>SBOM &lt;b&gt;not&lt;\/b&gt; found<\/span>/);
  assert.ok(notice.querySelector(".history-reload"));
  app.i18n.change("en");
  app.VersionHistory.translate();
  assert.match(notice.innerHTML, /SBOM &lt;b&gt;not&lt;\/b&gt; found/);
  assert.match(notice.innerHTML, /data-i18n="reload">Reload</);
  assert.match(list.innerHTML, /v1\.2\.0/);

  app.Sbom.fetchReport = async () => { throw serviceError(500, "failed to create PDF"); };
  choose(app, 0, "download");
  await flush();
  assert.match(notice.innerHTML, /status-msg-error[^>]*><span>failed to create PDF<\/span>/);
});

test("a row downloads its PDF report through the same request and tells the result in the card", async () => {
  const app = makeApp("zh");
  await loadHistory(app, ["v1.2.0"]);
  const pending = deferred();
  const asked = [];
  const saved = [];
  app.Sbom.fetchReport = (...args) => { asked.push(args); return pending.promise; };
  app.Sbom.saveReport = report => saved.push(report.filename);
  choose(app, 0, "download");
  const notice = app.getElementById("version-history-notice");
  assert.deepEqual(asked, [["A", "v1.2.0"]]);
  assert.match(notice.innerHTML, /status-msg-loading[^>]*><span data-i18n="reportPreparing">正在產製 PDF 報告…</);
  // A second download cannot start while the first runs.
  const button = choose(app, 0, "download");
  assert.equal(asked.length, 1);
  assert.match(app.getElementById(button.dataset.menu).innerHTML, /data-action="download"[^>]*aria-disabled="true"/);
  pending.resolve({ filename: "v1.2.0.pdf", pdf: {} });
  await flush();
  assert.deepEqual(saved, ["v1.2.0.pdf"]);
  assert.match(notice.innerHTML, /已交由瀏覽器下載 v1\.2\.0\.pdf，請在瀏覽器的下載清單查找。/);

  app.Sbom.fetchReport = async () => { throw new Error("PDF report unavailable"); };
  choose(app, 0, "download");
  await flush();
  assert.match(notice.innerHTML, /status-msg-error[^>]*><span data-i18n="reportDownloadError">無法產製 PDF 報告，請再試一次。</);
});

test("a project switch closes an open version dialog and drops a late report", async () => {
  const app = makeApp();
  await loadHistory(app, ["v1.2.0"]);
  const pending = deferred();
  const saved = [];
  app.Sbom.fetchReport = () => pending.promise;
  app.Sbom.saveReport = report => saved.push(report);
  choose(app, 0, "download");
  choose(app, 0, "rename");
  assert.equal(app.getElementById("version-rename-dialog").open, true);
  app.State.projectID = null;
  app.Project._selectionGen++;
  app.VersionHistory.invalidate();
  assert.equal(app.getElementById("version-rename-dialog").open, false);
  pending.resolve({ filename: "late.pdf", pdf: {} });
  await flush();
  assert.deepEqual(saved, []);
  assert.equal(app.getElementById("version-history-notice").innerHTML, "");
});
