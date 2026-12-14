// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // BREADCRUMB — project › view › selected tab or compared pair, as plain text
    // ═══════════════════════════════════════════════════════════════════════════

    // The trail for a state: the project (when one is selected), the view, then
    // the selected version or the version history tab, or the compared pair.
    // With no project created yet, and in the tutorial, there is only the view.
    export function breadcrumbParts(state) {
      if (state.view === "tutorial") return [{ kind: "view", text: t("tutorialBtn") }];
      if (state.noProjects) return [{ kind: "view", text: t(state.view === "diff" ? "crumbDiff" : "crumbAnalysis") }];
      const parts = [];
      if (state.projectID && state.projectName) parts.push({ kind: "project", text: state.projectName });
      if (state.view === "diff") {
        parts.push({ kind: "view", text: t("crumbDiff") });
        const pair = state.comparedPair;
        if (pair) parts.push({ kind: "current", text: `${pair.a} → ${pair.b}` });
      } else {
        parts.push({ kind: "view", text: t("crumbAnalysis") });
        const version = state.activeTab?.dataset?.version;
        parts.push({ kind: "current", text: version ?? t("historyTab") });
      }
      return parts;
    }

    export function renderBreadcrumb() {
      const nav = document.getElementById("breadcrumb");
      const list = document.getElementById("breadcrumb-list");
      if (!nav || !list) return;
      nav.setAttribute("aria-label", t("breadcrumbLabel"));
      const parts = breadcrumbParts(State);
      list.innerHTML = parts.map((part, i) => {
        const title = part.kind === "view" ? "" : ` title="${esc(part.text)}"`;
        const current = i === parts.length - 1 ? ' aria-current="page"' : "";
        return `<li class="breadcrumb-item breadcrumb-${part.kind}"${current}><span class="breadcrumb-text"${title}>${esc(part.text)}</span></li>`;
      }).join("");
    }
