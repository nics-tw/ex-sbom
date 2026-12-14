// SPDX-License-Identifier: MIT

import { localizeText } from "../../shared/dom.js";
import { failureMessage, failureCode } from "../../shared/api.js";
import { openDialog, closeDialog, isDialogBusy, setDialogBusy, setFieldError } from "../../shared/dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // PROJECT DIALOGS — new project and rename project (one name field), and the
    // delete confirmation. The caller passes what submitting does; these dialogs
    // own validation, the busy state, the messages and where focus goes:
    // open → the name field (form) or 「取消」 (confirmation); a failed submit →
    // back to the field, or to 「取消」 when the project no longer exists; success
    // → the dialog closes and focus goes to successFocus; cancel → returnFocus.
    // ═══════════════════════════════════════════════════════════════════════════

    // What a failed request means: a duplicate name, a project that no longer
    // exists, or a generic retry — from the service's code when it sent a known
    // one, else from the HTTP status (409, 404). The key decides the flow and is
    // the fallback sentence when the code has no sentence of its own and the
    // service gave no text (failureMessage).
    export function projectErrorKey(action, error) {
      const code = failureCode(error);
      if (code === "PROJECT_NAME_EXISTS" && action !== "delete") return "projectNameTaken";
      if (code === "PROJECT_NOT_FOUND") return "projectNotFound";
      if (code) return { create: "projectCreateFailed", rename: "projectRenameFailed", delete: "projectDeleteFailed" }[action];
      if (error?.status === 409 && action !== "delete") return "projectNameTaken";
      if (error?.status === 404) return "projectNotFound";
      return { create: "projectCreateFailed", rename: "projectRenameFailed", delete: "projectDeleteFailed" }[action];
    }

    const PROJECT_NAME_TEXT = {
      create: { title: "projectNew", submit: "projectCreate" },
      rename: { title: "projectRenameTitle", submit: "projectRename" },
    };

    export const ProjectDialogs = {
      _name: null,
      _delete: null,

      bind() {
        const nameDialog = document.getElementById("project-name-dialog");
        const deleteDialog = document.getElementById("project-delete-dialog");
        if (!nameDialog || !deleteDialog) return;
        document.getElementById("project-name-form").addEventListener("submit", event => {
          event.preventDefault();
          this._submitName();
        });
        document.getElementById("project-name-input").addEventListener("input", () => {
          if (this._name && !this._name.gone) this._clearNameError();
        });
        document.getElementById("project-delete-submit").addEventListener("click", () => this._submitDelete());
        for (const dialog of [nameDialog, deleteDialog]) {
          dialog.addEventListener("click", event => {
            if (event.target.closest?.("[data-dialog-close]")) this._dismiss(dialog);
          });
        }
      },

      // action: "create" | "rename"; current: the name to start from (rename);
      // submit(name) resolves on success and throws the API error otherwise;
      // onGone() runs after the dialog closes when the project no longer existed.
      openName({ action, current = "", submit, returnFocus, successFocus, onGone }) {
        const dialog = document.getElementById("project-name-dialog");
        const input = document.getElementById("project-name-input");
        const text = PROJECT_NAME_TEXT[action];
        this._name = { action, current, submit, returnFocus, successFocus, onGone, gone: false };
        localizeText(document.getElementById("project-name-title"), text.title);
        localizeText(document.getElementById("project-name-submit"), text.submit);
        document.getElementById("project-name-submit").disabled = false;
        input.value = current;
        this._clearNameError();
        openDialog(dialog, { focus: input, returnFocus, onClose: () => this._dismiss(dialog) });
      },

      // name: the project's name for the question; submit() as above.
      openDelete({ name, submit, returnFocus, successFocus, onGone }) {
        const dialog = document.getElementById("project-delete-dialog");
        this._delete = { submit, returnFocus, successFocus, onGone, gone: false };
        localizeText(document.getElementById("project-delete-text"), "projectDeleteConfirm", name);
        document.getElementById("project-delete-submit").disabled = false;
        setFieldError(null, document.getElementById("project-delete-error"), null);
        const cancel = document.getElementById("project-delete-cancel");
        openDialog(dialog, { focus: cancel, returnFocus, onClose: () => this._dismiss(dialog) });
      },

      _clearNameError() {
        setFieldError(document.getElementById("project-name-input"), document.getElementById("project-name-error"), null);
      },

      // Close / 取消 / Esc: nothing was done; a project found missing is reloaded.
      _dismiss(dialog) {
        if (isDialogBusy(dialog)) return;
        const mode = dialog.id === "project-name-dialog" ? this._name : this._delete;
        if (dialog.id === "project-name-dialog") this._name = null;
        else this._delete = null;
        closeDialog(dialog);
        if (mode?.gone) mode.onGone?.();
      },

      async _submitName() {
        const mode = this._name;
        const dialog = document.getElementById("project-name-dialog");
        if (!mode || mode.gone || isDialogBusy(dialog)) return;
        const input = document.getElementById("project-name-input");
        const error = document.getElementById("project-name-error");
        const submit = document.getElementById("project-name-submit");
        const name = input.value.trim();
        if (!name) {
          setFieldError(input, error, "projectNameRequired");
          input.focus();
          return;
        }
        if (mode.action === "rename" && name === mode.current) {
          this._name = null;
          closeDialog(dialog);
          return;
        }
        this._clearNameError();
        setDialogBusy(dialog, true, submit);
        try {
          await mode.submit(name);
        } catch (e) {
          if (this._name !== mode) return;
          setDialogBusy(dialog, false);
          const key = projectErrorKey(mode.action, e);
          const message = failureMessage(e, key);
          if (key === "projectNotFound") {
            mode.gone = true;
            setFieldError(input, error, message, [], { invalid: false });
            submit.disabled = true;
            document.getElementById("project-name-cancel").focus();
          } else {
            setFieldError(input, error, message, key === "projectNameTaken" ? [name] : [], { invalid: key === "projectNameTaken" });
            input.focus();
          }
          return;
        }
        if (this._name !== mode) return;
        this._name = null;
        closeDialog(dialog, { returnFocus: mode.successFocus });
      },

      async _submitDelete() {
        const mode = this._delete;
        const dialog = document.getElementById("project-delete-dialog");
        if (!mode || mode.gone || isDialogBusy(dialog)) return;
        const error = document.getElementById("project-delete-error");
        const submit = document.getElementById("project-delete-submit");
        setFieldError(null, error, null);
        setDialogBusy(dialog, true, submit);
        try {
          await mode.submit();
        } catch (e) {
          if (this._delete !== mode) return;
          setDialogBusy(dialog, false);
          const key = projectErrorKey("delete", e);
          if (key === "projectNotFound") {
            mode.gone = true;
            submit.disabled = true;
          }
          setFieldError(null, error, failureMessage(e, key));
          document.getElementById("project-delete-cancel").focus();
          return;
        }
        if (this._delete !== mode) return;
        this._delete = null;
        closeDialog(dialog, { returnFocus: mode.successFocus });
      },
    };
