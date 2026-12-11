// SPDX-License-Identifier: MIT


    // ═══════════════════════════════════════════════════════════════════════════
    // Project owns projectID, Sbom owns the open and active tabs, and i18n owns language.
    // Request ownership stays with each feature, alongside its render and reset logic.
    // ═══════════════════════════════════════════════════════════════════════════
    export const State = {
      projectID: null,
      uploadedFiles: new Set(),
      activeTab: null,
      language: "en",
    };
