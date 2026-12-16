// SPDX-License-Identifier: MIT

import { t } from "./i18n.js";

    export function localizeText(element, key, ...args) {
      element.dataset.i18n = key;
      if (args.length) element.dataset.i18nArgs = JSON.stringify(args);
      else delete element.dataset.i18nArgs;
      element.textContent = t(key, ...args);
    }

    // Shows a failed request's message (see failureMessage in api.js): the
    // service's own text as plain text, without an i18n key so a language
    // change leaves it as it is, or a translated sentence with its key kept: the
    // one for the service's code with its params (failure.args), else the
    // fallback with the caller's args. failureHtml does not show a detail: the
    // codes that carry one only occur in the import dialog, which uses showFailure.
    export function showFailure(element, failure, ...args) {
      if (failure?.detail && !failure.text) {
        // The translated sentence, and under it the service's own detail as plain
        // text (it stays as it is when the language changes).
        delete element.dataset.i18n;
        delete element.dataset.i18nArgs;
        const body = document.createElement("span");
        body.className = "status-msg-body";
        const sentence = document.createElement("span");
        sentence.className = "failure-sentence";
        localizeText(sentence, failure.key, ...(Array.isArray(failure.args) ? failure.args : args));
        const detail = document.createElement("span");
        detail.className = "failure-detail";
        detail.textContent = failure.detail;
        body.append(sentence, detail);
        element.replaceChildren(body);
      } else if (failure?.text) {
        delete element.dataset.i18n;
        delete element.dataset.i18nArgs;
        element.textContent = failure.text;
      } else {
        localizeText(element, failure?.key, ...(Array.isArray(failure?.args) ? failure.args : args));
      }
    }

    // The same as markup for a template: one element (tag, with the given
    // attributes) holding the service's text escaped, or the translated
    // sentence (escaped, params included) with its key kept for the language change.
    export function failureHtml(failure, { tag = "span", attrs = "", args = [] } = {}) {
      if (failure?.text) return `<${tag}${attrs}>${esc(failure.text)}</${tag}>`;
      const values = Array.isArray(failure?.args) ? failure.args : args;
      const argsAttr = values.length ? ` data-i18n-args="${esc(JSON.stringify(values))}"` : "";
      return `<${tag}${attrs} data-i18n="${esc(failure?.key)}"${argsAttr}>${esc(t(failure?.key, ...values))}</${tag}>`;
    }

    // Whether a key press belongs to an input method that is composing text
    // (注音, 倉頡, …): Enter confirms the candidate and Esc cancels it, neither is
    // a command for the page. Safari reports the Enter that ends a composition
    // with isComposing false and keyCode 229.
    export function isComposingKey(event) {
      return Boolean(event?.isComposing) || event?.keyCode === 229;
    }

    // esc HTML-escapes a value before it is interpolated into innerHTML.
    // Every dynamic value coming from SBOM content, filenames, versions,
    // vulnerability data or API errors must go through this.
    export function esc(v) {
      return String(v ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
      }[c]));
    }
