// SPDX-License-Identifier: MIT

import { t } from "./i18n.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // QUERY STATUS — whether the service queried a component for known
    // vulnerabilities. A component reports `query_status` "completed" or, when
    // it was not queried, "not_run" with a `query_reason`; "failed" (defined by
    // the service, never set on a component today) means no data either. A
    // missing or any other status keeps the component as it always was shown.
    // ═══════════════════════════════════════════════════════════════════════════
    const UNQUERIED_STATUSES = ["not_run", "failed"];

    export function isUnqueried(component) {
      return UNQUERIED_STATUSES.includes(component?.query_status);
    }

    // The sentence for a `query_reason`; an unknown or missing reason gets the
    // general one.
    const QUERY_REASON_KEYS = {
      missing_purl: "queryReasonMissingPurl",
      invalid_purl: "queryReasonInvalidPurl",
      unsupported_ecosystem: "queryReasonUnsupportedEcosystem",
      missing_version: "queryReasonMissingVersion",
      not_queried: "queryReasonNotQueried",
    };

    export function queryReasonKey(reason) {
      return typeof reason === "string" && Object.hasOwn(QUERY_REASON_KEYS, reason)
        ? QUERY_REASON_KEYS[reason]
        : "queryReasonNotQueried";
    }

    // The quiet mark 「未查詢」: a dashed circle and the word (never colour alone).
    export function unqueriedMarkHtml() {
      return `<span class="query-mark" data-i18n="queryNotQueried">${t("queryNotQueried")}</span>`;
    }
