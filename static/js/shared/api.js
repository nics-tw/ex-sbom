// SPDX-License-Identifier: MIT

// The service explains a failure with a stable `code` (and `params`) beside an
// `error` text that is English or Chinese whatever the interface language. The
// interface shows, in this order: the translated sentence for a code it knows,
// with the params filled in; otherwise the service's text; otherwise the
// translated fallback sentence of the action.
export function serviceText(body) {
  const text = body && typeof body === "object" ? body.error : undefined;
  return typeof text === "string" && text.trim() ? text : "";
}

// Every code of util/msg/msg.go → the string key shown for it and the params it
// fills in, in the order of the key's {0}, {1}. null: the code says nothing a
// user can act on, so the action's fallback sentence is shown. A code missing
// here (a new one) shows the service's text; tests/js/app.failure-message.test.mjs
// reads msg.go and fails until the new code is listed. detail: the service's text
// names what is wrong in the file (the parser's reason), so it is shown under the
// translated sentence.
export const FAILURE_CODES = {
  INVALID_REQUEST: null,
  MISSING_PARAM: null,
  INTERNAL_ERROR: null,
  FILE_TOO_LARGE: { key: "uploadTooLarge" },
  XML_NOT_SUPPORTED: { key: "uploadXmlNotSupported" },
  INVALID_JSON: { key: "uploadInvalidJson" },
  UNSUPPORTED_FILE_TYPE: { key: "uploadUnsupportedType" },
  INVALID_SBOM: { key: "uploadUnreadable" },
  SPDX_PARSE_FAILED: { key: "uploadSpdxParseFailed", detail: true },
  CYCLONEDX_PARSE_FAILED: { key: "uploadCycloneDxParseFailed", detail: true },
  SCAN_FAILED: { key: "uploadScanFailed" },
  INVALID_PREVIEW_TOKEN: { key: "uploadPreviewExpired" },
  CHECKSUM_MISMATCH: { key: "uploadChecksumMismatch" },
  PROJECT_NOT_FOUND: { key: "projectNotFound" },
  PROJECT_NAME_EXISTS: { key: "projectNameTaken", params: ["name"] },
  SBOM_NOT_FOUND: { key: "versionNotFound" },
  COMPONENT_NOT_FOUND: { key: "componentNotFound", params: ["component"] },
  VERSION_EXISTS: { key: "versionNameTaken", params: ["version"] },
  DUPLICATE_FILE: { key: "uploadDuplicate", params: ["existing_version"] },
};

// The code of a failed request when the interface knows it, else "". Flows use
// it before the status to decide what to do (the status stays the fallback).
export function failureCode(error) {
  const code = error?.code;
  return typeof code === "string" && Object.hasOwn(FAILURE_CODES, code) ? code : "";
}

// The error a failed response is turned into: `status` lets callers tell
// expected failures (404, 409) apart; `code` and `params` are the service's code
// ("" and {} when it sent none); `serviceText` is its own text or "" (the
// message then only names the status, for the console).
export function requestError(status, body) {
  const text = serviceText(body);
  const error = new Error(text || `HTTP ${status}`);
  error.status = status;
  error.serviceText = text;
  error.code = body && typeof body === "object" && typeof body.code === "string" ? body.code : "";
  error.params = body && typeof body === "object" && body.params && typeof body.params === "object" ? body.params : {};
  return error;
}

// Reads a failed response that did not go through _json (preview, commit,
// report): a body that is not JSON counts as no text and no code.
export function responseError(resp) {
  return resp.json().catch(() => null).then(json => requestError(resp.status, json));
}

// The params a code's sentence needs, as text in the order of the key's
// placeholders, or null when one is missing (the code is then not usable).
function failureArgs(names, params) {
  const args = [];
  for (const name of names) {
    const value = params && typeof params === "object" && Object.hasOwn(params, name) ? params[name] : undefined;
    if (typeof value === "number" && Number.isFinite(value)) args.push(String(value));
    else if (typeof value === "string" && value.trim()) args.push(value);
    else return null;
  }
  return args;
}

// What to show for a failed request: { text, key, args?, detail? }. A known code
// gives { text: "", key, args } (its sentence and params, with the service's text
// as detail for the codes marked so; a code in FAILURE_CODES as null gives the
// fallback key); otherwise text is the service's own text ("" when
// it gave none) and key the fallback sentence, shown only when text is "". A
// thrown error that did not come from a response (network failure, abort, a body
// that is not JSON) has neither. `keys` replaces the sentence of a code where
// the action has a more precise one (e.g. a delete of a version that is gone).
export function failureMessage(error, fallbackKey, keys = {}) {
  const code = failureCode(error);
  if (code) {
    const entry = FAILURE_CODES[code];
    const key = Object.hasOwn(keys, code) ? keys[code] : entry?.key;
    if (!key) return { text: "", key: fallbackKey };
    const args = failureArgs(entry?.params ?? [], error.params);
    const detail = entry?.detail && typeof error.serviceText === "string" ? error.serviceText.trim() : "";
    if (args) return detail ? { text: "", key, args, detail } : { text: "", key, args };
  }
  const text = typeof error?.serviceText === "string" && error.serviceText.trim() ? error.serviceText : "";
  return { text, key: fallbackKey };
}

export const Api = {
  async _json(url, opts = {}) {
    const resp = await fetch(url, opts);
    const json = await resp.json().catch(() => ({}));
    if (!resp.ok) throw requestError(resp.status, json);
    return json;
  },

  getProjects(signal)    { return this._json("/projects", { signal }); },
  getProject(id, signal) { return this._json(`/projects/${encodeURIComponent(id)}`, { signal }); },
  createProject(name) {
    return this._json("/projects", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name }),
    });
  },
  renameProject(id, name) {
    return this._json(`/projects/${encodeURIComponent(id)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name }),
    });
  },
  deleteProject(id)  { return this._json(`/projects/${encodeURIComponent(id)}`, { method: "DELETE" }); },

  previewSBOM(projectID, file, signal) {
    const form = new FormData();
    form.append("file", file);
    return fetch(`/projects/${projectID}/sboms/preview`, { method: "POST", body: form, signal });
  },

  commitSBOM(projectID, version, bomResult, sha256, bomTimestamp, previewToken) {
    return fetch(`/projects/${projectID}/sboms`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version, bom_result: bomResult, sha256, bom_timestamp: bomTimestamp, preview_token: previewToken }),
    });
  },
  getReport(projectID, version, language) {
    return fetch(`/projects/${encodeURIComponent(projectID)}/sboms/${encodeURIComponent(version)}/report?lang=${encodeURIComponent(language)}`, { redirect: "error" });
  },
  listVersions(projectID, signal) {
    return this._json(`/projects/${projectID}/versions`, { signal });
  },
  renameSBOM(projectID, name, newName) {
    return this._json(`/projects/${projectID}/sboms/${encodeURIComponent(name)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ version: newName }),
    });
  },
  deleteSBOM(projectID, name) {
    return this._json(`/projects/${projectID}/sboms/${encodeURIComponent(name)}`, { method: "DELETE" });
  },

  getTopology(projectID, name, signal) {
    return this._json(`/projects/${projectID}/sboms/${encodeURIComponent(name)}/topology`, { signal });
  },
  getComponent(projectID, sbom, comp, signal) {
    return this._json(`/projects/${projectID}/sboms/${encodeURIComponent(sbom)}/topology/component?component=${encodeURIComponent(comp)}`, { signal });
  },
  getVulnDep(projectID, sbom, comp, signal) {
    return this._json(`/projects/${projectID}/sboms/${encodeURIComponent(sbom)}/topology/component/vuln-dep?component=${encodeURIComponent(comp)}`, { signal });
  },
  search(projectID, q, signal) {
    return this._json(`/projects/${projectID}/search?q=${encodeURIComponent(q)}`, { signal });
  },
  diff(projectID, a, b, signal) {
    return this._json(`/projects/${projectID}/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`, { signal });
  },
};
