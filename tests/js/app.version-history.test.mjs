// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

// The menu of each row's 「⋯」 button is written next to it; a new list gets new
// menu elements, as innerHTML gives the browser.
let rowMenus = new Map();

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

function makeElement(tag = "div") {
  const listeners = new Map();
  const classes = new Set();
  let html = "";
  const el = {
    tagName: tag.toUpperCase(), dataset: {}, style: {}, value: "", textContent: "",
    className: "", children: [], parentNode: null, options: [], selectedIndex: -1,
    buttons: new Map(),
    open: false,
    showModal() { this.open = true; },
    close() { this.open = false; },
    setAttribute(name, value) { this[name] = String(value); },
    getAttribute(name) { return this[name] ?? null; },
    removeAttribute(name) { delete this[name]; },
    focus() {},
    classList: {
      add(...names) { names.forEach(name => classes.add(name)); },
      remove(...names) { names.forEach(name => classes.delete(name)); },
      contains(name) { return classes.has(name); },
      toggle(name, force) {
        const on = force ?? !classes.has(name);
        if (on) classes.add(name); else classes.delete(name);
        return on;
      },
    },
    get innerHTML() { return html; },
    set innerHTML(value) {
      html = String(value);
      this.children = [];
      if (tag === "select") {
        const options = [...html.matchAll(/<option value="([^"]*)"([^>]*)>(.*?)<\/option>/g)];
        this.options = options.map(([, value, , text]) => ({ value, text }));
        this.selectedIndex = options.length ? Math.max(0, options.findIndex(([, , attrs]) => attrs.includes("selected"))) : -1;
        this.value = this.options[this.selectedIndex]?.value ?? "";
      }
    },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; },
    remove() { this.parentNode?.removeChild(this); },
    addEventListener(type, listener) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(listener);
    },
    async fire(type, event = {}) {
      for (const listener of listeners.get(type) ?? []) await listener(event);
    },
    querySelector(selector) {
      if (selector === ".sbom-tab-label") return this.children.find(child => child.className.split(" ").includes("sbom-tab-label")) ?? null;
      if (selector === "div") return this.children.find(child => child.tagName === "DIV") ?? null;
      return null;
    },
    querySelectorAll(selector) {
      if (!selector.startsWith(".version-")) return [];
      const buttons = [...html.matchAll(/<button\b([^>]*)>/g)]
        .filter(([, attrs]) => attrs.includes(selector.slice(1)))
        .map(([, attrs]) => {
          const button = makeElement("button");
          button.dataset.version = attrs.match(/data-version="([^"]*)"/)?.[1] ?? "";
          const menu = attrs.match(/data-menu="([^"]*)"/)?.[1];
          if (menu) {
            button.dataset.menu = menu;
            button.menu = makeElement();
            rowMenus.set(menu, button.menu);
          }
          return button;
        });
      this.buttons.set(selector, buttons);
      return buttons;
    },
  };
  return el;
}

function makeApp() {
  const elements = new Map();
  rowMenus = new Map();
  const getElementById = id => {
    if (rowMenus.has(id)) return rowMenus.get(id);
    if (!elements.has(id)) elements.set(id, makeElement());
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: makeElement, body: makeElement() },
    navigator: { language: "en" }, window: {}, console, AbortController,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + "\n;globalThis.__test = { Project, State, Api, VersionHistory, Sbom, SbomModal, MainTab, ComponentModal };", sandbox);
  sandbox.__test.VersionHistory.bind();
  return { ...sandbox.__test, getElementById };
}

// Renames or deletes a version the way the user does: the row's 「⋯」, the menu
// item, then the dialog's submit. Resolves when the dialog has finished.
function rowAction(getElementById, button, action, name = "renamed") {
  button.fire("click");
  button.menu.fire("click", {
    target: { closest: () => ({ dataset: { action }, getAttribute: () => null }) },
  });
  if (action === "rename") {
    getElementById("version-rename-input").value = name;
    return getElementById("version-rename-form").fire("submit", { preventDefault() {} });
  }
  return getElementById("version-delete-submit").fire("click");
}

const version = name => ({ version: name, created_at: "2026-01-01T00:00:00Z" });
const flush = () => new Promise(resolve => setImmediate(resolve));

test("save sends the preview token and ignores completion after switching projects", async () => {
  const { State, Api, Sbom, SbomModal, VersionHistory, getElementById } = makeApp();
  const pending = deferred();
  const calls = [];
  const rendered = [];
  Api.commitSBOM = (...args) => { calls.push(args); return pending.promise; };
  Sbom.addTab = name => rendered.push(name);
  VersionHistory.load = () => rendered.push("history");
  State.projectID = "A";
  Object.assign(SbomModal, { _projectID: "A", _bomResult: {}, _sha256: "hash", _previewToken: "token" });
  getElementById("sbom-version-input").value = "shared";
  const commit = SbomModal.commit();
  assert.equal(calls[0][0], "A");
  assert.equal(calls[0][5], "token");
  State.projectID = "B";
  SbomModal.open();
  const button = getElementById("sbom-modal-commit-btn");
  button.disabled = true;
  button.textContent = "B save pending";
  pending.resolve({ ok: true, json: async () => ({}) });
  await commit;
  assert.deepEqual(rendered, []);
  assert.equal(button.disabled, true);
  assert.equal(button.textContent, "B save pending");
});

for (const action of ["rename", "delete"]) {
  test(`late project ${action} preserves the currently selected project`, async () => {
    const { Project, State, Api } = makeApp();
    const pending = deferred();
    const projects = [{ ID: "A", Name: "renamed" }, { ID: "B", Name: "Project B" }];
    Api.getProjects = async () => ({
      data: { current: "renamed", projects: action === "delete" ? projects.slice(1) : projects },
    });
    Api.getProject = async id => ({ data: { project_id: id } });
    Api.listVersions = async () => ({ data: [] });
    Api.renameProject = Api.deleteProject = () => pending.promise;
    State.projectID = "A";
    Project._select("A");
    const mutation = Project[action]("A", "renamed");
    await Project.get("B");
    pending.resolve({});
    await mutation;
    assert.equal(Project.selectedID(), "B");
    assert.equal(State.projectID, "B");
  });
}

test("switch clears A's actions while B is still loading", async () => {
  const { Project, State, Api, Sbom, getElementById } = makeApp();
  const pendingB = deferred();
  Api.getProject = id => id === "A"
    ? Promise.resolve({ data: { project_id: id } }) : pendingB.promise;
  Api.listVersions = () => Promise.resolve({ data: [version("shared")] });
  await Project.get("A");
  await flush();
  Sbom.addTab("shared", false);

  const loadingB = Project.get("B");
  assert.equal(State.projectID, null);
  assert.equal(State.uploadedFiles.size, 0);
  assert.equal(getElementById("file-tabs").children.length, 0);
  assert.match(getElementById("version-history-list").innerHTML, /Select a project to view versions/);

  pendingB.resolve({ data: { project_id: "B" } });
  await loadingB;
  assert.equal(State.projectID, "B");
});

test("delayed A history cannot replace B's same-named versions", async () => {
  const { Project, State, Api, VersionHistory, getElementById } = makeApp();
  const pending = { A: deferred(), B: deferred() };
  Api.getProject = id => Promise.resolve({ data: { project_id: id } });
  Api.listVersions = id => pending[id].promise;
  await Project.get("A");
  await Project.get("B");
  pending.B.resolve({ data: [version("shared"), version("only-B")] });
  await flush();
  pending.A.resolve({ data: [version("shared"), version("only-A")] });
  await flush();

  assert.equal(State.projectID, "B");
  assert.equal(VersionHistory._projectID, "B");
  assert.deepEqual(Array.from(VersionHistory._versions, v => v.version), ["shared", "only-B"]);
  const history = getElementById("version-history-list");
  assert.match(history.innerHTML, /only-B/);
  assert.doesNotMatch(history.innerHTML, /only-A/);
});

for (const action of ["rename", "delete"]) {
  test(`late A ${action} completion cannot mutate B's same-named history`, async () => {
    const { Project, Api, VersionHistory, Sbom, getElementById } = makeApp();
    Api.getProject = id => Promise.resolve({ data: { project_id: id } });
    Api.listVersions = id => Promise.resolve({ data: [version("shared"), version(`only-${id}`)] });
    const history = getElementById("version-history-list");
    await Project.get("A");
    await flush();

    const button = history.buttons.get(".version-menu-btn")[0];
    const pending = deferred();
    const calls = [];
    const apiMethod = action === "rename" ? "renameSBOM" : "deleteSBOM";
    Api[apiMethod] = (...args) => { calls.push(args); return pending.promise; };
    let tabChanges = 0;
    Sbom.renameTab = () => { tabChanges++; };
    Sbom.removeTab = () => { tabChanges++; };

    const mutation = rowAction(getElementById, button, action);
    await Project.get("B");
    await flush();
    await rowAction(getElementById, button, action); // A's detached row must no longer start another mutation.
    pending.resolve(action === "rename" ? { data: { version: "renamed" } } : { data: {} });
    await mutation;

    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], "A");
    assert.equal(calls[0][1], "shared");
    assert.equal(tabChanges, 0);
    assert.equal(VersionHistory._projectID, "B");
    assert.deepEqual(Array.from(VersionHistory._versions, v => v.version), ["shared", "only-B"]);
    assert.match(history.innerHTML, /only-B/);
  });
}

test("rename completion refreshes a newer load of the same project", async () => {
  const { Project, Api, VersionHistory, getElementById } = makeApp();
  Api.getProject = id => Promise.resolve({ data: { project_id: id } });
  const names = ["shared", "shared", "renamed"];
  Api.listVersions = () => Promise.resolve({ data: [version(names.shift())] });
  const history = getElementById("version-history-list");
  await Project.get("A");
  await flush();

  const button = history.buttons.get(".version-menu-btn")[0];
  const pending = deferred();
  Api.renameSBOM = () => pending.promise;
  const mutation = rowAction(getElementById, button, "rename");
  await VersionHistory.load(); // This response still predates the rename.
  pending.resolve({ data: { version: "renamed" } });
  await mutation;
  await flush();

  assert.deepEqual(Array.from(VersionHistory._versions, v => v.version), ["renamed"]);
  assert.match(history.innerHTML, /renamed/);
});

test("renamed tab keeps its icon and can be closed and reopened", async () => {
  const { Sbom, State, getElementById } = makeApp();
  Sbom.addTab("old", false);
  const tabs = getElementById("file-tabs");
  const tab = tabs.children[0];
  const [icon, label, close] = tab.children;
  const svg = icon.innerHTML;

  Sbom.renameTab("old", "new");
  assert.equal(tab.dataset.version, "new");
  assert.equal(label.textContent, "new");
  assert.equal(icon.innerHTML, svg);
  assert.equal(State.uploadedFiles.has("old"), false);
  await close.fire("click", { stopPropagation() {} });
  assert.equal(State.uploadedFiles.has("new"), false);
  assert.equal(tabs.children.length, 0);

  Sbom.addTab("new", false);
  assert.equal(tabs.children[0].dataset.version, "new");
});

test("deleting the last project clears its tabs and version history", async () => {
  const { Project, State, Api, Sbom, getElementById } = makeApp();
  State.projectID = "A";
  Project._select("A");
  Sbom.addTab("shared", false);
  Api.deleteProject = () => Promise.resolve({ data: {} });
  Api.getProjects = () => Promise.resolve({ data: { projects: [] } });

  await Project.delete("A");

  assert.equal(State.projectID, null);
  assert.equal(Project.selectedID(), "");
  assert.equal(State.uploadedFiles.size, 0);
  assert.equal(getElementById("file-tabs").children.length, 0);
  assert.match(getElementById("version-history-list").innerHTML, /Select a project to view versions/);
  assert.equal(getElementById("project-menu-btn-text").textContent, "Select project");
  assert.equal(State.noProjects, true);
  assert.equal(getElementById("project-empty").hidden, false);
});

test("changing the selected file cancels an in-flight preview and ignores its result", async () => {
  const { State, Api, SbomModal, getElementById } = makeApp();
  const pending = deferred();
  const old = { name: "old.json" };
  const next = { name: "next.json" };
  let signal;
  let rendered = false;

  State.projectID = "A";
  SbomModal.open();
  const fileInput = getElementById("sbom-file-input");
  fileInput.files = [old];
  Api.previewSBOM = (_project, _file, activeSignal) => {
    signal = activeSignal;
    return pending.promise;
  };
  SbomModal._renderPreviewTopology = () => { rendered = true; };
  const response = SbomModal.preview();
  fileInput.files = [next];
  SbomModal._onFileSelected(fileInput.files);
  pending.resolve({ ok: true, json: async () => ({ data: {
    bom_result: {}, preview_token: "old-token", summary: { component_count: 1, vuln_count: 0 },
  } }) });
  await response;

  assert.equal(signal?.aborted, true);
  assert.equal(rendered, false);
  assert.equal(getElementById("sbom-modal-preview-btn").disabled, false);
  assert.equal(getElementById("sbom-modal-step1-error").textContent, "");
});

test("Enter while saving does not start a second version creation", async () => {
  const { State, Api, SbomModal, getElementById } = makeApp();
  const pending = deferred();
  let calls = 0;
  Api.commitSBOM = () => {
    calls++;
    return pending.promise;
  };
  State.projectID = "A";
  Object.assign(SbomModal, { _projectID: "A", _bomResult: {}, _sha256: "hash", _previewToken: "token" });
  getElementById("sbom-version-input").value = "version";
  const first = SbomModal.commit();
  const second = SbomModal.commit();
  pending.resolve({ ok: false, json: async () => ({ error: "failure" }) });
  await Promise.all([first, second]);
  assert.equal(calls, 1);
});


test("closing the upload dialog cancels the request and drops a late preview failure", async () => {
  const { State, Api, SbomModal, getElementById } = makeApp();
  let reject;
  const pending = new Promise((_resolve, rejectPromise) => { reject = rejectPromise; });
  let signal;
  Api.previewSBOM = (_project, _file, activeSignal) => {
    signal = activeSignal;
    return pending;
  };
  State.projectID = "A";
  SbomModal.open();
  getElementById("sbom-file-input").files = [{ name: "example.json" }];
  const response = SbomModal.preview();
  SbomModal.close();
  reject(new Error("Late failure"));
  await response;

  assert.equal(signal.aborted, true);
  assert.equal(getElementById("sbom-modal").open, false);
  assert.equal(getElementById("sbom-modal-step1-error").textContent, "");
});

for (const action of ["rename", "delete"]) {
  test(`version ${action} updates an open analysis tab after switching to diff`, async () => {
    const { Project, Api, MainTab, Sbom, getElementById } = makeApp();
    Api.getProject = async id => ({ data: { project_id: id } });
    Api.listVersions = async () => ({ data: [version("old")] });
    await Project.get("A");
    await flush();
    Sbom.addTab("old", false);

    const mutation = deferred();
    Api[action === "rename" ? "renameSBOM" : "deleteSBOM"] = () => mutation.promise;
    const history = getElementById("version-history-list");
    const changed = rowAction(getElementById, history.buttons.get(".version-menu-btn")[0], action);
    MainTab.show("diff");
    mutation.resolve(action === "rename" ? { data: { version: "renamed" } } : {});
    await changed;

    assert.deepEqual(
      getElementById("file-tabs").children.map(tab => tab.dataset.version),
      action === "rename" ? ["renamed"] : [],
    );
  });
}

test("component details show one LEV note for disabled scans and retain individual evidence elsewhere", () => {
  const { ComponentModal, getElementById } = makeApp();
  const vulns = [{ id: "CVE-2025-0001" }, { id: "CVE-2025-0002" }];
  const content = getElementById("component-modal-content");

  ComponentModal._renderDetails({ vulns, lev_archive_status: "disabled" });
  assert.equal((content.innerHTML.match(/LEV was disabled at scan time/g) || []).length, 1);
  assert.doesNotMatch(content.innerHTML, />LEV</);

  ComponentModal._renderDetails({
    vulns: [vulns[0], { ...vulns[1], epss: "0.5", epss_partial: true, lev: "0.37", lev_partial: true }],
    lev_archive_status: "configured",
  });
  assert.doesNotMatch(content.innerHTML, /LEV was disabled/);
  assert.match(content.innerHTML, /LEV<\/span> <span class="cd-score-value cd-missing">Unavailable<\/span>/);
  assert.match(content.innerHTML, /EPSS<\/span> <span class="cd-score-value"><span class="cd-score-word">At least<\/span> 50\.00%<\/span>/);
  assert.match(content.innerHTML, /LEV<\/span> <span class="cd-score-value"><span class="cd-score-word">At least<\/span> 37\.00%<\/span>/);

  ComponentModal._renderDetails({ vulns });
  assert.doesNotMatch(content.innerHTML, /LEV was disabled/);
  assert.match(content.innerHTML, /LEV<\/span> <span class="cd-score-value cd-missing">Unavailable<\/span>/);
});

test("component remediation separates the verified target from individual advisory candidates", () => {
  const { ComponentModal, State, getElementById } = makeApp();
  const content = getElementById("component-modal-content");
  const comp = {
    name: "example", version: "1.0", suggested_fix_version: "9.9",
    vulns: [{ id: "GHSA-example", suggest_fix_version: "9.9" }],
    remediation: {
      priority: "urgent", installed_confirmed: true, installed_version: "1.0", upgrade: "1.1",
      driver_id: "GHSA-example", driver_kev_status: "listed", driver_kev_ids: ["CVE-A"],
      kev_status: "listed", kev_ids: ["CVE-A", "CVE-B"], residual_kev: ["CVE-B"], total: 2, covered: 1,
      cvss: 7.5, epss: 0, lev: 0.0999999, lev_partial: true, likelihood: 1, likelihood_complete: true,
    },
  };
  ComponentModal._renderDetails(comp);
  let [action, details] = content.innerHTML.split("</section>");
  assert.match(action, /Update immediately<\/h3>/);
  assert.match(action, /example · 1.0 → 1.1/);
  assert.match(action, /Confirm actual deployment and exposure/);
  assert.match(action, /Known exploitation \(CISA KEV\)/);
  assert.doesNotMatch(action, /100%/);
  assert.match(action, /Expected coverage: 1\/2 findings/);
  assert.match(action, /without confirmed coverage: CVE-B/);
  assert.ok(action.indexOf("import the updated SBOM") < action.indexOf("GHSA-example"));
  assert.match(action, /EPSS: 0\.00% · LEV: At least 9\.99%/);
  assert.match(action, /Component KEV status · Listed by CISA KEV · CVE-A · CVE-B/);
  assert.doesNotMatch(action, /9\.9<|9\.9 /);
  assert.match(details, /Advisory fix candidate<\/h4><p[^>]*>9\.9<\/p>/);

  State.language = "zh";
  comp.remediation.indirect = true;
  comp.remediation.display_name = "example (module-b)";
  ComponentModal._renderDetails(comp);
  [action] = content.innerHTML.split("</section>");
  assert.match(action, /已知遭利用（CISA KEV）/);
  assert.match(action, /EPSS: 0\.00% · LEV: 至少 9\.99%/);
  assert.doesNotMatch(action, /100%/);
  assert.match(action, /example \(module-b\) · 1.0 → 1.1/);
  assert.match(action, /確認上游相依元件/);
  comp.remediation = {
    ...comp.remediation, priority: "review", upgrade: "", indirect: false, driver_id: "<example>", kev_status: "unknown",
    lev_disabled: true, likelihood: 0, likelihood_complete: false,
    driver_kev_status: "unknown", driver_kev_ids: [], kev_ids: [], residual_kev: [],
  };
  ComponentModal._renderDetails(comp);
  [action, details] = content.innerHTML.split("</section>");
  assert.match(action, /無已驗證版本/);
  assert.match(action, /參閱各筆公告的修補或緩解措施/);
  assert.match(action, /KEV 未知/);
  assert.match(action, /已啟用來源最大值（LEV 停用）: 至少 0\.00%/);
  assert.match(action, /決定順位的弱點：&lt;example&gt;/);
  assert.doesNotMatch(action, /→|預計涵蓋|<example>/);
  assert.match(details, /公告所列的候選修補版本<\/h4><p[^>]*>9\.9<\/p>/);
});
