// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Sbom } from "../topology/topology.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";
import { Search } from "../search/search.js";
import { MainTab } from "../shell/shell.js";
import { SbomModal } from "../import-dialog/import-dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // PROJECT — project CRUD + UI state sync
    // ═══════════════════════════════════════════════════════════════════════════
    export const Project = {
      _list: new RequestSlot(),
      _selection: new RequestSlot(),
      _selectionGen: 0,

      async load(autoLoad = true, selectID = null) {
        const request = this._list.begin();
        const selection = this._selectionGen;
        try {
          const json = await Api.getProjects(request.controller.signal);
          if (!this._list.owns(request)) return;
          const { projects, current } = json.data;
          const sel = document.getElementById("project-select");
          const preferred = selection === this._selectionGen && selectID !== null
            ? String(selectID) : sel.value;
          const selected = (projects || []).some(w => String(w.ID) === preferred)
            ? preferred : String((projects || []).find(w => w.Name === current)?.ID ?? projects?.[0]?.ID ?? "");
          sel.innerHTML = (projects || [])
            .map(w => `<option value="${esc(w.ID)}"${String(w.ID) === selected ? " selected" : ""}>${esc(w.Name)}</option>`)
            .join("");
          const name = (projects || []).find(w => String(w.ID) === String(State.projectID))?.Name;
          document.getElementById("project-current").textContent = name ? `(${name})` : "";
          if (autoLoad && selection === this._selectionGen) {
            if (sel.value) await this.get(sel.value);
            else this._apply({ data: { project_id: null } });
          }
        } catch (e) {
          if (this._list.owns(request)) console.error("Failed to load projects:", e);
        } finally {
          this._list.finish(request);
        }
      },

      _apply(json) {
        State.projectID = json.data?.project_id ?? null;
        ComponentModal.close();
        SbomModal.close();
        Sbom.reset();
        document.getElementById("upload-status").innerHTML = "";
        Search.clear();

        // Default to SBOM 分析 tab on project load
        MainTab.show("analysis");

        const sel = document.getElementById("project-select");
        const opt = sel.options[sel.selectedIndex];
        document.getElementById("project-current").textContent = State.projectID && opt ? `(${opt.text})` : "";
      },

      async get(id) {
        this._selectionGen++;
        const request = this._selection.begin({ id });
        this._apply({ data: { project_id: null } });
        try {
          const json = await Api.getProject(request.id, request.controller.signal);
          if (!this._selection.owns(request)) return;
          const sel = document.getElementById("project-select");
          if (sel && sel.value !== String(id)) return;
          this._apply(json);
        } catch (e) {
          if (this._selection.owns(request)) console.error("Failed to get project:", e);
        } finally {
          this._selection.finish(request);
        }
      },

      async create(name) {
        const selection = this._selectionGen;
        try {
          const json = await Api.createProject(name);
          const stillSelected = selection === this._selectionGen;
          await this.load(stillSelected, stillSelected ? json.data.project_id : null);
        } catch (e) {
          console.error("Failed to create project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to create project");
        }
      },

      async rename(id, name) {
        const selection = this._selectionGen;
        try {
          await Api.renameProject(id, name);
          await this.load(false);
        } catch (e) {
          console.error("Failed to rename project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to rename project");
        }
      },

      async delete(id) {
        const selection = this._selectionGen;
        try {
          await Api.deleteProject(id);
          const sel = document.getElementById("project-select");
          const deletedSelection = String(sel.value || State.projectID) === String(id);
          if (deletedSelection) {
            this._selectionGen++;
            this._selection.cancel();
            this._apply({ data: { project_id: null } });
          }
          await this.load(deletedSelection);
        } catch (e) {
          console.error("Failed to delete project:", e);
          if (selection === this._selectionGen) alert(e.message || "Failed to delete project");
        }
      },
    };
