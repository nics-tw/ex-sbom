// SPDX-License-Identifier: MIT
// What a failed request shows: the translated sentence for the service's `code`
// (with its `params`) when the interface knows the code, otherwise the service's
// own `error` text, otherwise the translated fallback sentence (shared/api.js
// FAILURE_CODES / failureMessage and shared/dom.js showFailure / failureHtml),
// run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();
const HOSTILE = '<img src=x onerror="alert(1)"> \'quoted\' & ' + "x".repeat(300);

function makeApp(language = "en") {
  const shown = [];
  const element = () => {
    const el = { dataset: {}, textContent: "", hidden: false, attributes: {},
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return this.attributes[name] ?? null; },
      removeAttribute(name) { delete this.attributes[name]; } };
    shown.push(el);
    return el;
  };
  const sandbox = {
    document: {
      addEventListener() {}, getElementById: () => null,
      // i18n.apply() re-translates every element that keeps an i18n key.
      querySelectorAll: selector => selector === "[data-i18n]" ? shown.filter(el => el.dataset.i18n) : [],
    },
    navigator: { language: "en" }, window: {}, console,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { Api, i18n, serviceText, requestError, responseError, failureMessage,
      showFailure, failureHtml, setFieldError, FAILURE_CODES, failureCode, commitFailureFlow,
      projectErrorKey, versionRenameErrorKey, versionDeleteErrorKey, VERSION_DELETE_KEYS };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return { ...app, element, sandbox };
}

test("the service's error text is told apart from no text", () => {
  const { serviceText, failureMessage, requestError } = makeApp();
  assert.equal(serviceText({ error: "Project name already exists" }), "Project name already exists");
  assert.equal(serviceText({ error: "" }), "");
  assert.equal(serviceText({ error: "   " }), "");
  assert.equal(serviceText({ error: 409 }), "");
  assert.equal(serviceText({ error: { message: "x" } }), "");
  assert.equal(serviceText({ error: null }), "");
  assert.equal(serviceText({}), "");
  assert.equal(serviceText(null), "");
  assert.equal(serviceText(undefined), "");
  assert.equal(serviceText("Project name already exists"), "");

  const withText = requestError(409, { error: "版本「shop1」已存在" });
  assert.equal(withText.status, 409);
  assert.equal(withText.serviceText, "版本「shop1」已存在");
  assert.equal(withText.message, "版本「shop1」已存在");
  assert.deepEqual({ ...failureMessage(withText, "uploadSaveError") }, { text: "版本「shop1」已存在", key: "uploadSaveError" });

  // No text: the status only names itself (for the console) and is never shown.
  const without = requestError(500, null);
  assert.equal(without.message, "HTTP 500");
  assert.equal(without.serviceText, "");
  assert.deepEqual({ ...failureMessage(without, "uploadSaveError") }, { text: "", key: "uploadSaveError" });
  for (const body of [{ error: "" }, { error: 12 }, {}, undefined]) {
    assert.equal(failureMessage(requestError(400, body), "k").text, "");
  }
  // A thrown error that is not a failed response (network, abort, a plain Error).
  assert.equal(failureMessage(new TypeError("Failed to fetch"), "searchFailed").text, "");
  assert.equal(failureMessage(new Error("internal data"), "searchFailed").text, "");
  assert.equal(failureMessage(null, "searchFailed").key, "searchFailed");
  assert.equal(failureMessage(undefined, "searchFailed").text, "");
});

test("Api._json and responseError carry the service's text and the status", async () => {
  const { Api, responseError, failureMessage, sandbox } = makeApp();
  const reply = (status, body) => ({ ok: status < 400, status, json: async () => (typeof body === "string" ? JSON.parse(body) : body) });
  sandbox.fetch = async () => reply(409, { error: "Project name already exists" });
  await assert.rejects(Api.createProject("A"), error => error.status === 409 && error.serviceText === "Project name already exists");
  sandbox.fetch = async () => reply(500, "not json");
  await assert.rejects(Api.getProjects(), error => error.status === 500 && error.serviceText === "" && error.message === "HTTP 500");
  sandbox.fetch = async () => { throw new TypeError("Failed to fetch"); };
  await assert.rejects(Api.getProjects(), error => failureMessage(error, "k").text === "");

  const parsed = await responseError(reply(502, { error: "vulnerability scan failed: no packages found in scan" }));
  assert.equal(parsed.status, 502);
  assert.equal(failureMessage(parsed, "uploadScanFailed").text, "vulnerability scan failed: no packages found in scan");
  const html = await responseError(reply(500, "<html>"));
  assert.equal(failureMessage(html, "reportDownloadError").text, "");
});

test("showFailure shows the service's text as plain text and keeps it across a language change", () => {
  const { showFailure, failureMessage, requestError, element, i18n } = makeApp("zh");
  const service = element();
  const fallback = element();
  service.dataset.i18n = "loading";
  showFailure(service, failureMessage(requestError(400, { error: HOSTILE }), "uploadUnreadable"));
  showFailure(fallback, failureMessage(new TypeError("offline"), "uploadPreviewError"));
  assert.equal(service.textContent, HOSTILE);
  assert.equal(service.dataset.i18n, undefined);
  assert.equal(fallback.textContent, "無法預覽 SBOM，請再試一次。");
  assert.equal(fallback.dataset.i18n, "uploadPreviewError");

  i18n.change("en");
  assert.equal(service.textContent, HOSTILE);
  assert.equal(fallback.textContent, "Could not preview the SBOM. Please try again.");
});

test("failureHtml escapes the service's text and keeps the fallback's key", () => {
  const { failureHtml, failureMessage, requestError } = makeApp("zh");
  const html = failureHtml(failureMessage(requestError(500, { error: HOSTILE }), "diffFailed"), { tag: "p", attrs: ' role="alert"' });
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /data-i18n/);
  assert.match(html, /^<p role="alert">&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt; &#39;quoted&#39; &amp; x+<\/p>$/);
  assert.equal(failureHtml(failureMessage(new Error("x"), "diffFailed"), { attrs: ' role="alert"' }),
    '<span role="alert" data-i18n="diffFailed">無法比對這兩個版本，請再試一次。</span>');
  assert.equal(failureHtml({ text: "", key: "uploadDuplicate" }, { args: ["v1"] }),
    '<span data-i18n="uploadDuplicate" data-i18n-args="[&quot;v1&quot;]">' + "此檔案已存在於版本 v1，請返回改選其他檔案。" + "</span>");
});

test("a field message takes a failure: the service's text, or the fallback with its arguments", () => {
  const { setFieldError, failureMessage, requestError, element } = makeApp("zh");
  const field = element();
  const message = element();
  message.hidden = true;
  setFieldError(field, message, failureMessage(requestError(409, { error: "Project name already exists" }), "projectNameTaken"), ["A"]);
  assert.equal(message.textContent, "Project name already exists");
  assert.equal(message.hidden, false);
  assert.equal(field.attributes["aria-invalid"], "true");
  setFieldError(field, message, failureMessage(requestError(409, {}), "projectNameTaken"), ["A"]);
  assert.equal(message.textContent, "專案「A」已存在，請改用其他名稱。");
  assert.equal(message.dataset.i18n, "projectNameTaken");
});

// ── Error codes ────────────────────────────────────────────────────────────────
const root = new URL("../../", import.meta.url);
const MSG_GO = "util/msg/msg.go";
// The codes the service can send, read from its source: `CodeX = "X"`.
const goCodes = [...readFileSync(new URL(MSG_GO, root), "utf8").matchAll(/^\s*(Code\w+)\s*=\s*"([A-Z0-9_]+)"/gm)]
  .map(m => ({ name: m[1], code: m[2] }));
// Codes deliberately shown with the service's own text (rule 2). None for now.
const SERVICE_TEXT_CODES = [];

test("every code in util/msg/msg.go is mapped to a sentence or deliberately left to the service's text", () => {
  const { FAILURE_CODES, i18n } = makeApp();
  assert.ok(goCodes.length >= 19, `${MSG_GO} — found only ${goCodes.length} codes — the test no longer reads the Code constants; fix the pattern`);
  const errors = [];
  for (const { name, code } of goCodes) {
    if (!Object.hasOwn(FAILURE_CODES, code) && !SERVICE_TEXT_CODES.includes(code)) {
      errors.push(`${MSG_GO} — ${name} = "${code}" is new — add it to FAILURE_CODES in static/js/shared/api.js (a string key with both languages in shared/i18n.js, or null for the action's fallback), or list it in SERVICE_TEXT_CODES in this test to show the service's text`);
    }
  }
  for (const code of [...Object.keys(FAILURE_CODES), ...SERVICE_TEXT_CODES]) {
    if (!goCodes.some(c => c.code === code)) errors.push(`static/js/shared/api.js — FAILURE_CODES lists "${code}", which ${MSG_GO} no longer defines — delete the entry`);
  }
  for (const [code, entry] of Object.entries(FAILURE_CODES)) {
    if (entry === null) continue;
    for (const lang of ["en", "zh"]) {
      const text = i18n.data[lang][entry.key];
      if (typeof text !== "string") { errors.push(`FAILURE_CODES.${code} — key "${entry.key}" is missing in the ${lang} table of shared/i18n.js — add it`); continue; }
      const placeholders = new Set([...text.matchAll(/\{(\d+)\}/g)].map(m => Number(m[1])));
      const count = (entry.params ?? []).length;
      if (placeholders.size !== count || [...placeholders].some(i => i >= count)) {
        errors.push(`FAILURE_CODES.${code} — "${entry.key}" (${lang}) has placeholders {${[...placeholders].join("},{")}} but the entry fills ${count} param(s) — make them agree`);
      }
    }
  }
  assert.deepEqual(errors, []);
});

test("the params each mapped code fills in are the ones the service sends", () => {
  const { FAILURE_CODES } = makeApp();
  const handlers = ["internal/handler/sbom/handler.go", "internal/handler/workspace/handler.go", "internal/handler/topology/handler.go"]
    .map(path => readFileSync(new URL(path, root), "utf8")).join("\n");
  const errors = [];
  for (const [code, entry] of Object.entries(FAILURE_CODES)) {
    const name = goCodes.find(c => c.code === code)?.name;
    for (const param of entry?.params ?? []) {
      const sent = new RegExp(`msg\\.${name},\\s*msg\\.RespParams:\\s*gin\\.H\\{"${param}":`);
      if (!sent.test(handlers)) errors.push(`FAILURE_CODES.${code} — no handler sends params.${param} with msg.${name} — check internal/handler and fix the params of the entry`);
    }
  }
  assert.deepEqual(errors, []);
});

test("a known code shows its sentence with the params, before the service's text and the fallback", () => {
  const app = makeApp();
  const { requestError, failureCode } = app;
  // Plain copies: arrays made inside the sandbox have another Array prototype.
  const failureMessage = (...args) => JSON.parse(JSON.stringify(app.failureMessage(...args)));
  const versionTaken = requestError(409, { error: "版本「shop1」已存在", code: "VERSION_EXISTS", params: { version: "shop1" } });
  assert.equal(versionTaken.code, "VERSION_EXISTS");
  assert.equal(failureCode(versionTaken), "VERSION_EXISTS");
  assert.deepEqual({ ...failureMessage(versionTaken, "uploadSaveError") }, { text: "", key: "versionNameTaken", args: ["shop1"] });
  assert.deepEqual({ ...failureMessage(requestError(409, { error: "相同檔案已存在，版本：shop1", code: "DUPLICATE_FILE", params: { existing_version: "shop1" } }), "uploadSaveError") },
    { text: "", key: "uploadDuplicate", args: ["shop1"] });
  assert.deepEqual({ ...failureMessage(requestError(400, { error: "Invalid JSON format", code: "INVALID_JSON" }), "uploadUnreadable") },
    { text: "", key: "uploadInvalidJson", args: [] });
  // Codes that tell the user nothing: the action's fallback, not their English text.
  for (const code of ["INTERNAL_ERROR", "INVALID_REQUEST", "MISSING_PARAM"]) {
    assert.deepEqual({ ...failureMessage(requestError(500, { error: "sql: connection refused", code, params: { param: "id" } }), "diffFailed") },
      { text: "", key: "diffFailed" });
  }
  // An unknown (future) code, or none: the service's text.
  assert.deepEqual({ ...failureMessage(requestError(400, { error: "Quota exceeded", code: "QUOTA_EXCEEDED" }), "uploadPreviewError") },
    { text: "Quota exceeded", key: "uploadPreviewError" });
  assert.equal(failureCode(requestError(400, { code: "QUOTA_EXCEEDED" })), "");
  assert.equal(failureCode(requestError(400, { code: "__proto__" })), "");
  assert.equal(failureCode(requestError(400, { code: "hasOwnProperty" })), "");
  // A code whose param is missing or not text cannot fill its sentence: the text, else the fallback.
  for (const params of [undefined, {}, { name: "" }, { name: { x: 1 } }, { name: null }]) {
    assert.deepEqual({ ...failureMessage(requestError(409, { error: "Project name already exists", code: "PROJECT_NAME_EXISTS", params }), "projectNameTaken") },
      { text: "Project name already exists", key: "projectNameTaken" });
  }
  assert.deepEqual({ ...failureMessage(requestError(409, { code: "PROJECT_NAME_EXISTS" }), "projectCreateFailed") }, { text: "", key: "projectCreateFailed" });
  // Neither code nor text: the fallback (non-JSON body, network failure).
  assert.deepEqual({ ...failureMessage(requestError(502, null), "uploadScanFailed") }, { text: "", key: "uploadScanFailed" });
  assert.deepEqual({ ...failureMessage(new TypeError("Failed to fetch"), "searchFailed") }, { text: "", key: "searchFailed" });
  // An action can name a more precise sentence for a code.
  assert.deepEqual({ ...failureMessage(requestError(404, { error: "SBOM not found", code: "SBOM_NOT_FOUND" }), "versionDeleteNotFound", { SBOM_NOT_FOUND: "versionDeleteNotFound" }) },
    { text: "", key: "versionDeleteNotFound", args: [] });
});

test("a code's sentence re-translates on a language change and its params stay inert text", async () => {
  const { showFailure, failureHtml, failureMessage, requestError, responseError, element, i18n } = makeApp("zh");
  const reply = body => ({ ok: false, status: 404, json: async () => body });
  const failure = failureMessage(await responseError(reply({ error: "component not found", code: "COMPONENT_NOT_FOUND", params: { component: HOSTILE } })), "componentLoadError");
  const el = element();
  showFailure(el, failure);
  assert.equal(el.textContent, `此版本中找不到元件「${HOSTILE}」。`);
  assert.equal(el.dataset.i18n, "componentNotFound");
  const html = failureHtml(failure, { tag: "p", attrs: ' role="alert"' });
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /^<p role="alert" data-i18n="componentNotFound" data-i18n-args="\[&quot;&lt;img src=x onerror=\\&quot;alert\(1\)\\&quot;&gt; &#39;quoted&#39; &amp; x+&quot;\]">此版本中找不到元件「&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt; &#39;quoted&#39; &amp; x+」。<\/p>$/);
  // The code's params win over the caller's fallback arguments.
  const named = element();
  showFailure(named, failureMessage(requestError(409, { code: "PROJECT_NAME_EXISTS", params: { name: "核心簽章服務" } }), "projectNameTaken"), "typed name");
  assert.equal(named.textContent, "專案「核心簽章服務」已存在，請改用其他名稱。");
  // The three steps side by side: code, service text, fallback.
  const text = element();
  const fallback = element();
  showFailure(text, failureMessage(requestError(400, { error: "Quota exceeded", code: "QUOTA_EXCEEDED" }), "uploadPreviewError"));
  showFailure(fallback, failureMessage(requestError(500, null), "uploadPreviewError"));
  i18n.change("en");
  assert.equal(el.textContent, `Component \u201c${HOSTILE}\u201d could not be found in this version.`);
  assert.equal(named.textContent, "A project named \u201c核心簽章服務\u201d already exists. Choose another name.");
  assert.equal(text.textContent, "Quota exceeded");
  assert.equal(fallback.textContent, "Could not preview the SBOM. Please try again.");
  i18n.change("zh");
  assert.equal(text.textContent, "Quota exceeded");
  assert.equal(fallback.textContent, "無法預覽 SBOM，請再試一次。");
});

test("flows decide from the code first and from the status when there is no known code", () => {
  const { requestError, commitFailureFlow, projectErrorKey, versionRenameErrorKey, versionDeleteErrorKey } = makeApp();
  const coded = (status, code) => requestError(status, { error: "x", code });
  const flow = error => ({ ...commitFailureFlow(error) });
  assert.deepEqual(flow(coded(409, "VERSION_EXISTS")), { key: "uploadSaveError", field: true, lockCommit: false });
  assert.deepEqual(flow(coded(409, "DUPLICATE_FILE")), { key: "uploadSaveError", field: false, lockCommit: false });
  assert.deepEqual(flow(coded(400, "INVALID_PREVIEW_TOKEN")), { key: "uploadPreviewExpired", field: false, lockCommit: true });
  assert.deepEqual(flow(coded(400, "CHECKSUM_MISMATCH")), { key: "uploadPreviewExpired", field: false, lockCommit: true });
  assert.deepEqual(flow(coded(400, "MISSING_PARAM")), { key: "uploadSaveError", field: false, lockCommit: false });
  // No code, or an unknown one: as before by status.
  assert.deepEqual(flow(requestError(400, { error: "invalid preview token" })), { key: "uploadPreviewExpired", field: false, lockCommit: true });
  assert.deepEqual(flow(coded(400, "FUTURE_CODE")), { key: "uploadPreviewExpired", field: false, lockCommit: true });
  assert.deepEqual(flow(requestError(409, null)), { key: "uploadSaveError", field: false, lockCommit: false });

  assert.equal(projectErrorKey("create", coded(409, "PROJECT_NAME_EXISTS")), "projectNameTaken");
  assert.equal(projectErrorKey("rename", coded(404, "PROJECT_NOT_FOUND")), "projectNotFound");
  assert.equal(projectErrorKey("create", coded(409, "INTERNAL_ERROR")), "projectCreateFailed");
  assert.equal(projectErrorKey("create", requestError(409, {})), "projectNameTaken");
  assert.equal(versionRenameErrorKey(coded(409, "VERSION_EXISTS")), "versionNameTaken");
  assert.equal(versionRenameErrorKey(coded(404, "SBOM_NOT_FOUND")), "versionNotFound");
  assert.equal(versionRenameErrorKey(coded(404, "PROJECT_NOT_FOUND")), "versionNotFound");
  assert.equal(versionRenameErrorKey(coded(409, "MISSING_PARAM")), "versionRenameFailed");
  assert.equal(versionRenameErrorKey(requestError(404, {})), "versionNotFound");
  assert.equal(versionDeleteErrorKey(coded(404, "SBOM_NOT_FOUND")), "versionDeleteNotFound");
  assert.equal(versionDeleteErrorKey(coded(500, "INTERNAL_ERROR")), "versionDeleteFailed");
  assert.equal(versionDeleteErrorKey(requestError(404, {})), "versionDeleteNotFound");
});
