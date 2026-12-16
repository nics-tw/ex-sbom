// SPDX-License-Identifier: MIT
// The project menu (shared menu button logic and its content), the project dialogs
// (validation, error messages, busy state, focus) and the no-project state, run
// against a small fake DOM.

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
    return {
      id, dataset: {}, style: {}, textContent: "", innerHTML: "", value: "",
      children: [], hidden: false, disabled: false, open: false, attributes: {},
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return this.attributes[name] ?? null; },
      removeAttribute(name) { delete this.attributes[name]; },
      focus() { focus.id = this.id; },
      select() {},
      showModal() { this.open = true; },
      close() { this.open = false; },
      classList: {
        add(...names) { names.forEach(n => classes.add(n)); },
        remove(...names) { names.forEach(n => classes.delete(n)); },
        contains(name) { return classes.has(name); },
        toggle(name, force) { const on = force ?? !classes.has(name); if (on) classes.add(name); else classes.delete(name); return on; },
      },
      appendChild(child) { this.children.push(child); return child; },
      addEventListener(type, listener) { listeners.set(type, listener); },
      fire(type, event = {}) { return listeners.get(type)?.({ preventDefault() {}, ...event }); },
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
  }
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: () => makeElement(), body: makeElement(), querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, Project, ProjectDialogs, Api, Breadcrumb, i18n,
      menuKeyTarget, menuTypeaheadTarget, menuPlacement, projectMenuHtml, projectErrorKey };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  app.Api.listVersions = async () => ({ data: [] });
  return { ...app, getElementById, focus };
}

const apiError = status => Object.assign(new Error("backend text"), { status });
// A failed response whose body carries the service's own text (as Api._json throws it).
const serviceError = (status, text) => Object.assign(new Error(text), { status, serviceText: text });
const flush = () => new Promise(resolve => setImmediate(resolve));
function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

test("menu keys wrap, Home and End jump, other keys do nothing", () => {
  const { menuKeyTarget } = makeApp();
  assert.equal(menuKeyTarget("ArrowDown", 0, 3), 1);
  assert.equal(menuKeyTarget("ArrowDown", 2, 3), 0);
  assert.equal(menuKeyTarget("ArrowUp", 0, 3), 2);
  assert.equal(menuKeyTarget("ArrowDown", -1, 3), 0);
  assert.equal(menuKeyTarget("Home", 2, 3), 0);
  assert.equal(menuKeyTarget("End", 0, 3), 2);
  assert.equal(menuKeyTarget("Enter", 1, 3), -1);
  assert.equal(menuKeyTarget("ArrowDown", 0, 0), -1);
});

test("typing a character moves to the next item starting with it, wrapping", () => {
  const { menuTypeaheadTarget } = makeApp();
  const labels = ["Alpha", "beta", "Bravo", "New project"];
  assert.equal(menuTypeaheadTarget(labels, 0, "b"), 1);
  assert.equal(menuTypeaheadTarget(labels, 1, "B"), 2);
  assert.equal(menuTypeaheadTarget(labels, 2, "b"), 1);
  assert.equal(menuTypeaheadTarget(labels, 3, "a"), 0);
  assert.equal(menuTypeaheadTarget(labels, 0, "z"), -1);
});

test("the menu opens below its button, moves up when there is no room, and stays in the viewport", () => {
  const { menuPlacement } = makeApp();
  const viewport = { width: 1440, height: 1020 };
  // A9a: switcher at x 24, y 116–154; menu 8px below, 2px to the left.
  assert.equal(JSON.stringify(menuPlacement({ left: 24, top: 116, bottom: 154 }, { width: 240, height: 364 }, viewport, { offset: -2 })),
    JSON.stringify({ top: 162, left: 22, maxHeight: 850 }));
  const low = menuPlacement({ left: 24, top: 900, bottom: 938 }, { width: 240, height: 364 }, viewport);
  assert.equal(low.top, 900 - 8 - 364);
  const narrow = menuPlacement({ left: 300, top: 100, bottom: 140 }, { width: 240, height: 100 }, { width: 390, height: 800 });
  assert.equal(narrow.left, 390 - 8 - 240);
});

test("menu content: project list in order with the selected one checked, then new, rename and delete", () => {
  const { projectMenuHtml } = makeApp("zh");
  const html = projectMenuHtml([{ ID: 1, Name: "資安防護入口網" }, { ID: 2, Name: "<核心>" }], "1", { name: "資安防護入口網" });
  const order = ["專案清單", "資安防護入口網", "&lt;核心&gt;", "新增專案", "目前專案：資安防護入口網", "重新命名專案", "刪除專案"]
    .map(text => html.indexOf(text));
  assert.ok(order.every(index => index >= 0), String(order));
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.match(html, /role="menuitemradio" tabindex="-1" data-action="select" class="menu-item" aria-checked="true" data-project-id="1"/);
  assert.match(html, /aria-checked="false" data-project-id="2"/);
  assert.equal((html.match(/role="separator"/g) || []).length, 2);
  assert.match(html, /class="menu-item menu-item-danger"[^>]*>.*刪除專案/s);
  assert.doesNotMatch(html, /<核心>/);
});

test("menu content without projects or without a loaded project leaves those sections out", () => {
  const { projectMenuHtml } = makeApp();
  const empty = projectMenuHtml([], "", null);
  assert.match(empty, /data-action="create"/);
  assert.doesNotMatch(empty, /menuitemradio|data-action="rename"|data-action="delete"|separator/);
  const loading = projectMenuHtml([{ ID: 1, Name: "A" }], "1", null);
  assert.doesNotMatch(loading, /data-action="rename"/);
});

test("backend failures map to the designed messages by status", () => {
  const { projectErrorKey } = makeApp();
  assert.equal(projectErrorKey("create", apiError(409)), "projectNameTaken");
  assert.equal(projectErrorKey("rename", apiError(409)), "projectNameTaken");
  assert.equal(projectErrorKey("rename", apiError(404)), "projectNotFound");
  assert.equal(projectErrorKey("delete", apiError(404)), "projectNotFound");
  assert.equal(projectErrorKey("create", apiError(500)), "projectCreateFailed");
  assert.equal(projectErrorKey("rename", new TypeError("offline")), "projectRenameFailed");
  assert.equal(projectErrorKey("delete", apiError(409)), "projectDeleteFailed");
});

test("with no project created the breadcrumb is only the view", () => {
  const { Breadcrumb } = makeApp("zh");
  const text = state => Array.from(Breadcrumb.parts(state), part => part.text);
  assert.deepEqual(text({ noProjects: true, projectID: null, view: "analysis", activeTab: null }), ["SBOM 分析"]);
  assert.deepEqual(text({ noProjects: true, projectID: null, view: "diff" }), ["版本比對"]);
});

test("a blank name is refused in the dialog without a request", async () => {
  const { ProjectDialogs, getElementById, focus } = makeApp("zh");
  ProjectDialogs.bind();
  let calls = 0;
  ProjectDialogs.openName({ action: "create", submit: async () => { calls++; } });
  assert.equal(getElementById("project-name-dialog").open, true);
  assert.equal(focus.id, "project-name-input");
  getElementById("project-name-input").value = "   ";
  await getElementById("project-name-form").fire("submit");
  const error = getElementById("project-name-error");
  assert.equal(calls, 0);
  assert.equal(error.hidden, false);
  assert.equal(error.textContent, "請輸入新專案名稱。");
  assert.equal(getElementById("project-name-input").attributes["aria-invalid"], "true");
  assert.equal(getElementById("project-name-input").attributes["aria-describedby"], "project-name-error");
  assert.equal(focus.id, "project-name-input");

  getElementById("project-name-input").value = "x";
  getElementById("project-name-input").fire("input");
  assert.equal(error.hidden, true);
  assert.equal(getElementById("project-name-input").attributes["aria-invalid"], undefined);
  assert.equal(getElementById("project-name-input").attributes["aria-describedby"], undefined);
});

test("a duplicate name shows the designed message with the name and returns focus to the field", async () => {
  const { ProjectDialogs, getElementById, focus } = makeApp("zh");
  ProjectDialogs.bind();
  ProjectDialogs.openName({ action: "create", submit: async () => { throw apiError(409); } });
  getElementById("project-name-input").value = "  核心簽章服務 ";
  getElementById("project-name-form").fire("submit");
  await flush();
  assert.equal(getElementById("project-name-error").textContent, "專案「核心簽章服務」已存在，請改用其他名稱。");
  assert.doesNotMatch(getElementById("project-name-error").textContent, /backend text/);
  assert.equal(getElementById("project-name-input").attributes["aria-invalid"], "true");
  assert.equal(focus.id, "project-name-input");
  assert.equal(getElementById("project-name-dialog").open, true);
});

test("the service's own text replaces the fallback in the dialogs; focus and marking follow the status as before", async () => {
  const { ProjectDialogs, getElementById, focus, i18n } = makeApp("zh");
  ProjectDialogs.bind();
  const error = getElementById("project-name-error");
  const input = getElementById("project-name-input");
  ProjectDialogs.openName({ action: "create", submit: async () => { throw serviceError(409, "Project name already exists"); } });
  input.value = "核心簽章服務";
  getElementById("project-name-form").fire("submit");
  await flush();
  assert.equal(error.textContent, "Project name already exists");
  assert.equal(error.dataset.i18n, undefined);
  assert.equal(input.attributes["aria-invalid"], "true");
  assert.equal(input.attributes["aria-describedby"], "project-name-error");
  assert.equal(focus.id, "project-name-input");
  i18n.change("en");
  assert.equal(error.textContent, "Project name already exists");

  let gone = 0;
  ProjectDialogs.openName({ action: "rename", current: "A", submit: async () => { throw serviceError(404, "Project not found"); }, onGone: () => { gone++; } });
  input.value = "B";
  getElementById("project-name-form").fire("submit");
  await flush();
  assert.equal(error.textContent, "Project not found");
  assert.equal(input.attributes["aria-invalid"], undefined);
  assert.equal(getElementById("project-name-submit").disabled, true);
  assert.equal(focus.id, "project-name-cancel");
  getElementById("project-name-dialog").fire("click", { target: { closest: () => ({}) } });
  assert.equal(gone, 1);

  ProjectDialogs.openDelete({ name: "A", submit: async () => { throw serviceError(500, "<b>disk</b> full"); } });
  getElementById("project-delete-submit").fire("click");
  await flush();
  assert.equal(getElementById("project-delete-error").textContent, "<b>disk</b> full");
  assert.equal(getElementById("project-delete-submit").disabled, false);
  assert.equal(focus.id, "project-delete-cancel");
});

test("rename of a project that no longer exists disables the button, focuses 取消 and reloads after closing", async () => {
  const { ProjectDialogs, getElementById, focus } = makeApp("zh");
  ProjectDialogs.bind();
  let gone = 0;
  const switcher = getElementById("project-menu-btn");
  ProjectDialogs.openName({ action: "rename", current: "資安防護入口網", returnFocus: switcher, submit: async () => { throw apiError(404); }, onGone: () => { gone++; } });
  assert.equal(getElementById("project-name-input").value, "資安防護入口網");
  getElementById("project-name-input").value = "資安防護入口網-v2";
  getElementById("project-name-form").fire("submit");
  await flush();
  assert.equal(getElementById("project-name-error").textContent, "找不到此專案，可能已被刪除。請重新選擇專案。");
  assert.equal(getElementById("project-name-input").attributes["aria-invalid"], undefined);
  assert.equal(getElementById("project-name-submit").disabled, true);
  assert.equal(focus.id, "project-name-cancel");
  assert.equal(gone, 0);
  getElementById("project-name-dialog").fire("click", { target: { closest: () => ({}) } });
  assert.equal(getElementById("project-name-dialog").open, false);
  assert.equal(focus.id, "project-menu-btn");
  assert.equal(gone, 1);
});

test("Esc is ignored while the request runs; success closes the dialog and focuses the switcher", async () => {
  const { ProjectDialogs, getElementById, focus } = makeApp();
  ProjectDialogs.bind();
  const pending = deferred();
  const names = [];
  const trigger = getElementById("project-empty-create");
  const switcher = getElementById("project-menu-btn");
  ProjectDialogs.openName({ action: "create", returnFocus: trigger, successFocus: switcher, submit: name => { names.push(name); return pending.promise; } });
  getElementById("project-name-input").value = "New one";
  getElementById("project-name-form").fire("submit");
  assert.equal(getElementById("project-name-submit").classList.contains("control-busy"), true);
  getElementById("project-name-dialog").fire("cancel");
  getElementById("project-name-form").fire("submit");
  assert.equal(getElementById("project-name-dialog").open, true);
  assert.deepEqual(names, ["New one"]);
  pending.resolve();
  await flush();
  assert.equal(getElementById("project-name-dialog").open, false);
  assert.equal(getElementById("project-name-submit").classList.contains("control-busy"), false);
  assert.equal(focus.id, "project-menu-btn");
});

test("cancelling returns focus to what opened the dialog", () => {
  const { ProjectDialogs, getElementById, focus } = makeApp();
  ProjectDialogs.bind();
  const trigger = getElementById("project-empty-create");
  ProjectDialogs.openName({ action: "create", returnFocus: trigger, successFocus: getElementById("project-menu-btn"), submit: async () => {} });
  getElementById("project-name-dialog").fire("cancel");
  assert.equal(getElementById("project-name-dialog").open, false);
  assert.equal(focus.id, "project-empty-create");
});

test("the delete confirmation names the project on two lines, starts on 取消 and shows failures", async () => {
  const { ProjectDialogs, getElementById, focus } = makeApp("zh");
  ProjectDialogs.bind();
  let attempt = 0;
  ProjectDialogs.openDelete({ name: "資安防護入口網", submit: async () => { attempt++; throw apiError(attempt === 1 ? 500 : 404); } });
  assert.equal(getElementById("project-delete-text").textContent, "確定要從應用程式刪除專案「資安防護入口網」？\nSBOM 資料仍保留在資料庫。");
  assert.equal(focus.id, "project-delete-cancel");
  getElementById("project-delete-submit").fire("click");
  await flush();
  assert.equal(getElementById("project-delete-error").textContent, "無法刪除專案，請再試一次。");
  assert.equal(getElementById("project-delete-submit").disabled, false);
  getElementById("project-delete-submit").fire("click");
  await flush();
  assert.equal(getElementById("project-delete-error").textContent, "找不到此專案，可能已被刪除。請重新選擇專案。");
  assert.equal(getElementById("project-delete-submit").disabled, true);
  assert.equal(focus.id, "project-delete-cancel");
});

test("creating a project selects it; renaming updates the switcher; deleting it selects the first remaining project", async () => {
  const { Project, State, Api, getElementById } = makeApp();
  let projects = [{ ID: 1, Name: "default" }];
  Api.getProjects = async () => ({ data: { projects } });
  Api.getProject = async id => ({ data: { project_id: Number(id) } });
  Api.createProject = async name => { projects = [...projects, { ID: 2, Name: name }]; return { data: { project_id: 2 } }; };
  Api.renameProject = async (id, name) => { projects = projects.map(p => (p.ID === Number(id) ? { ...p, Name: name } : p)); return { data: {} }; };
  Api.deleteProject = async id => { projects = projects.filter(p => p.ID !== Number(id)); return { data: {} }; };
  await Project.load();
  assert.equal(State.projectID, 1);

  await Project.create("Second");
  assert.equal(State.projectID, 2);
  assert.equal(State.projectName, "Second");
  assert.equal(getElementById("project-menu-btn-text").textContent, "Second");
  assert.equal(getElementById("project-menu-btn").attributes["aria-label"], "Project: Second");

  await Project.rename(2, "Renamed");
  assert.equal(State.projectID, 2);
  assert.equal(State.projectName, "Renamed");
  assert.equal(getElementById("project-menu-btn-text").textContent, "Renamed");

  await Project.delete(2);
  assert.equal(State.projectID, 1);
  assert.equal(getElementById("project-menu-btn-text").textContent, "default");
  assert.equal(State.noProjects, false);
  assert.equal(getElementById("project-empty").hidden, true);
});

test("a failed project list is not shown as \"no projects\"", async () => {
  const { Project, State, Api, getElementById } = makeApp();
  getElementById("project-empty").hidden = true;
  Api.getProjects = async () => { throw new Error("offline"); };
  const error = console.error;
  console.error = () => {};
  try {
    await Project.load();
  } finally {
    console.error = error;
  }
  assert.equal(State.noProjects, false);
  assert.equal(getElementById("main-content").dataset.projects, undefined);
  assert.equal(getElementById("project-empty").hidden, true);
});

test("after a not-found failure the list reloads; the view resets only when the loaded project is gone", async () => {
  const { Project, State, Api } = makeApp();
  let projects = [{ ID: 1, Name: "A" }, { ID: 2, Name: "B" }];
  let gets = 0;
  Api.getProjects = async () => ({ data: { projects } });
  Api.getProject = async id => { gets++; return { data: { project_id: Number(id) } }; };
  await Project.load(true, 2);
  assert.equal(State.projectID, 2);
  const before = gets;
  await Project._reloadAfterGone();
  assert.equal(gets, before);
  assert.equal(State.projectID, 2);
  projects = [{ ID: 1, Name: "A" }];
  await Project._reloadAfterGone();
  assert.equal(State.projectID, 1);
  assert.equal(Project.selectedID(), "1");
});
