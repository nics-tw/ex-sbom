// SPDX-License-Identifier: MIT

import { State, updateState } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Sbom } from "../topology/topology.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";
import { Search } from "../search/search.js";
import { MainTab } from "../shell/shell.js";
import { SbomModal } from "../import-dialog/import-dialog.js";
import { ProjectMenu } from "./project-menu.js";
import { ProjectDialogs } from "./project-dialogs.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // PROJECT — project list, selection, CRUD, the switcher and the no-project state
    // ═══════════════════════════════════════════════════════════════════════════
    export const Project = {
      _list: new RequestSlot(),
      _selection: new RequestSlot(),
      _selectionGen: 0,
      // The list as last loaded, in the API's order, and the project chosen in
      // the menu ("" for none; it can still be loading while State.projectID is null).
      _projects: [],
      _selectedID: "",
      _listed: false,

      selectedID() {
        return this._selectedID;
      },

      _nameOf(id) {
        return this._projects.find(project => String(project.ID) === String(id))?.Name;
      },

      _select(id) {
        this._selectedID = id === null || id === undefined ? "" : String(id);
        this._renderSwitcher();
      },

      _switcher() {
        return document.getElementById("project-menu-btn");
      },

      // menuPlacement: see ProjectMenu.bind.
      bind({ menuPlacement = null } = {}) {
        ProjectMenu.bind({
          placement: menuPlacement,
          state: () => ({
            projects: this._projects,
            checkedID: this._selectedID,
            current: State.projectID ? { name: this._nameOf(State.projectID) ?? "" } : null,
          }),
          onSelect: id => {
            if (String(id) === this._selectedID && String(State.projectID) === String(id)) return;
            this.get(id);
          },
          onCreate: () => this.openCreate(),
          onRename: () => this.openRename(),
          onDelete: () => this.openDelete(),
        });
        ProjectDialogs.bind();
        document.getElementById("project-empty-create")?.addEventListener("click", event => this.openCreate(event.currentTarget));
      },

      translate() {
        this._renderSwitcher();
      },

      // The switcher shows the selected project, or 「選擇專案」 when there is none.
      _renderSwitcher() {
        const button = this._switcher();
        const text = document.getElementById("project-menu-btn-text");
        if (!button || !text) return;
        const name = this._nameOf(this._selectedID);
        const label = name ?? t("projectChoose");
        text.textContent = label;
        button.setAttribute("aria-label", t("projectMenuButton", label));
        button.title = name ?? "";
      },

      // Shown only when the list loaded and is empty: a failed load is not "no projects".
      _renderNoProjects() {
        const none = this._listed && this._projects.length === 0;
        const main = document.getElementById("main-content");
        if (main?.dataset) {
          if (none) main.dataset.projects = "none";
          else delete main.dataset.projects;
        }
        const empty = document.getElementById("project-empty");
        if (empty) empty.hidden = !none;
        if (State.noProjects !== none) updateState({ noProjects: none });
      },

      async load(autoLoad = true, selectID = null) {
        const request = this._list.begin();
        const selection = this._selectionGen;
        try {
          const json = await Api.getProjects(request.controller.signal);
          if (!this._list.owns(request)) return;
          const { projects, current } = json.data;
          const list = projects || [];
          const preferred = selection === this._selectionGen && selectID !== null
            ? String(selectID) : this._selectedID;
          const selected = list.some(w => String(w.ID) === preferred)
            ? preferred : String(list.find(w => w.Name === current)?.ID ?? list[0]?.ID ?? "");
          this._projects = list;
          this._listed = true;
          this._select(selected);
          ProjectMenu.refresh();
          updateState({ projectName: this._nameOf(State.projectID) ?? "" });
          this._renderNoProjects();
          if (autoLoad && selection === this._selectionGen) {
            if (this._selectedID) await this.get(this._selectedID);
            else this._apply({ data: { project_id: null } });
          }
        } catch (e) {
          if (this._list.owns(request)) console.error("Failed to load projects:", e);
        } finally {
          this._list.finish(request);
        }
      },

      // loaded: the project's own answer arrived. The switch itself already
      // showed the analysis; a view chosen while the project was loading stays.
      _apply(json, { loaded = false } = {}) {
        const projectID = json.data?.project_id ?? null;
        updateState({ projectID, projectName: projectID ? this._nameOf(this._selectedID) ?? "" : "" });
        // An open menu shows 「目前專案」 and its actions for the project now loaded.
        ProjectMenu.refresh();
        ComponentModal.close();
        SbomModal.close();
        Sbom.reset();
        document.getElementById("upload-status").innerHTML = "";
        Search.clear();

        // Default to SBOM 分析 on project load (the tutorial stays open if shown)
        MainTab.showProject({ keepView: loaded });
      },

      async get(id) {
        this._selectionGen++;
        this._select(id);
        const request = this._selection.begin({ id });
        this._apply({ data: { project_id: null } });
        try {
          const json = await Api.getProject(request.id, request.controller.signal);
          if (!this._selection.owns(request)) return;
          if (this._selectedID !== String(id)) return;
          this._apply(json, { loaded: true });
        } catch (e) {
          if (this._selection.owns(request)) console.error("Failed to get project:", e);
        } finally {
          this._selection.finish(request);
        }
      },

      // create, rename and delete throw the API error; the dialogs show it.
      async create(name) {
        const selection = this._selectionGen;
        const json = await Api.createProject(name);
        const stillSelected = selection === this._selectionGen;
        await this.load(stillSelected, stillSelected ? json.data.project_id : null);
      },

      async rename(id, name) {
        await Api.renameProject(id, name);
        await this.load(false);
      },

      async delete(id) {
        await Api.deleteProject(id);
        const deletedSelection = String(this._selectedID || State.projectID) === String(id);
        if (deletedSelection) {
          this._selectionGen++;
          this._selection.cancel();
          this._apply({ data: { project_id: null } });
        }
        await this.load(deletedSelection);
      },

      // After a rename or delete found the project missing: reload the list and,
      // only if the loaded project is really gone, select the first remaining one.
      async _reloadAfterGone() {
        const loaded = State.projectID;
        await this.load(false);
        if (this._projects.some(project => String(project.ID) === String(loaded))) return;
        if (this._selectedID) await this.get(this._selectedID);
        else this._apply({ data: { project_id: null } });
      },

      // The dialogs: focus goes back to what opened them on cancel, and to the
      // switcher after a change (the menu item that opened them is gone).
      openCreate(trigger = this._switcher()) {
        ProjectDialogs.openName({
          action: "create",
          returnFocus: trigger,
          successFocus: this._switcher(),
          submit: name => this.create(name),
        });
      },

      openRename() {
        const id = State.projectID;
        const name = this._nameOf(id);
        if (!id || name === undefined) return;
        ProjectDialogs.openName({
          action: "rename",
          current: name,
          returnFocus: this._switcher(),
          successFocus: this._switcher(),
          submit: newName => this.rename(id, newName),
          onGone: () => this._reloadAfterGone(),
        });
      },

      openDelete() {
        const id = State.projectID;
        const name = this._nameOf(id);
        if (!id || name === undefined) return;
        ProjectDialogs.openDelete({
          name,
          returnFocus: this._switcher(),
          successFocus: this._switcher(),
          submit: () => this.delete(id),
          onGone: () => this._reloadAfterGone(),
        });
      },
    };
