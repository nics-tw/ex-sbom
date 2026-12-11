// SPDX-License-Identifier: MIT

import { t } from "./i18n.js";

    export function localizeText(element, key, ...args) {
      element.dataset.i18n = key;
      if (args.length) element.dataset.i18nArgs = JSON.stringify(args);
      else delete element.dataset.i18nArgs;
      element.textContent = t(key, ...args);
    }

    // esc HTML-escapes a value before it is interpolated into innerHTML.
    // Every dynamic value coming from SBOM content, filenames, versions,
    // vulnerability data or API errors must go through this.
    export function esc(v) {
      return String(v ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
      }[c]));
    }
