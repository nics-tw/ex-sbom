// SPDX-License-Identifier: MIT


    // ═══════════════════════════════════════════════════════════════════════════
    // Project owns projectID, projectName and noProjects (the list loaded empty), MainTab owns view, Sbom owns the open
    // and active tabs (activeTab null = the version history tab), Diff owns
    // comparedPair, and i18n owns language.
    // Request ownership stays with each feature, alongside its render and reset logic.
    // ═══════════════════════════════════════════════════════════════════════════
    export const State = {
      projectID: null,
      projectName: "",
      noProjects: false,
      view: "analysis",
      uploadedFiles: new Set(),
      activeTab: null,
      comparedPair: null,
      language: "en",
    };

    // Views that only mirror State (the breadcrumb) register once from main.js and
    // are called after every change made through updateState.
    const stateViews = [];
    export function onStateChange(render) { stateViews.push(render); }
    export function updateState(changes) {
      Object.assign(State, changes);
      for (const render of stateViews) render();
    }
