// SPDX-License-Identifier: MIT

import { localizeText } from "../../shared/dom.js";
import { openDialog, closeDialog, isDialogBusy, setDialogBusy, setFieldError } from "../../shared/dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // VERSION DIALOGS — rename a version (one name field) and confirm deleting
    // it. The caller passes what submitting does; the rename dialog owns its
    // validation, busy state, messages and focus: open → the name field; a
    // failed submit → back to the field, or to 「取消」 when the version no longer
    // exists; success → the dialog closes and focus goes to successFocus().
    // The delete dialog only asks: whatever the result, it closes and the caller
    // shows the outcome in the version history card.
    // ═══════════════════════════════════════════════════════════════════════════

    // The message for a failed rename, from its HTTP status: 409 a name in use,
    // 404 a version that no longer exists, anything else a generic retry.
    export function versionRenameErrorKey(error) {
      if (error?.status === 409) return "versionNameTaken";
      if (error?.status === 404) return "versionNotFound";
      return "versionRenameFailed";
    }

    // The card's message for a failed delete.
    export function versionDeleteErrorKey(error) {
      return error?.status === 404 ? "versionDeleteNotFound" : "versionDeleteFailed";
    }

    export const VersionDialogs = {
      _rename: null,
      _delete: null,

      bind() {
        const renameDialog = document.getElementById("version-rename-dialog");
        const deleteDialog = document.getElementById("version-delete-dialog");
        if (!renameDialog || !deleteDialog) return;
        document.getElementById("version-rename-form").addEventListener("submit", event => {
          event.preventDefault();
          return this._submitRename();
        });
        document.getElementById("version-rename-input").addEventListener("input", () => {
          if (this._rename && !this._rename.gone) this._clearRenameError();
        });
        document.getElementById("version-delete-submit").addEventListener("click", () => this._submitDelete());
        for (const dialog of [renameDialog, deleteDialog]) {
          dialog.addEventListener("click", event => {
            if (event.target.closest?.("[data-dialog-close]")) this._dismiss(dialog);
          });
        }
      },

      // current: the version's name; submit(name) resolves on success and throws
      // the API error otherwise; successFocus() names the element to focus after
      // success (asked after submit, once the list has been drawn again);
      // onGone() runs after the dialog closes when the version no longer existed.
      openRename({ current, submit, returnFocus, successFocus, onGone }) {
        const dialog = document.getElementById("version-rename-dialog");
        const input = document.getElementById("version-rename-input");
        this._rename = { current, submit, returnFocus, successFocus, onGone, gone: false };
        document.getElementById("version-rename-submit").disabled = false;
        input.value = current;
        this._clearRenameError();
        openDialog(dialog, { focus: input, returnFocus, onClose: () => this._dismiss(dialog) });
      },

      // version: named in the question; submit() resolves on success and throws
      // otherwise; after either the dialog closes and onDone(error | null) runs.
      openDelete({ version, submit, returnFocus, onDone }) {
        const dialog = document.getElementById("version-delete-dialog");
        this._delete = { submit, returnFocus, onDone };
        localizeText(document.getElementById("version-delete-text"), "historyConfirm", version);
        const cancel = document.getElementById("version-delete-cancel");
        openDialog(dialog, { focus: cancel, returnFocus, onClose: () => this._dismiss(dialog) });
      },

      // Closes both dialogs at once, busy or not (the project changed under them);
      // a request still running is left to the caller's own checks.
      closeAll() {
        for (const id of ["version-rename-dialog", "version-delete-dialog"]) {
          const dialog = document.getElementById(id);
          if (dialog?.open) closeDialog(dialog);
        }
        this._rename = null;
        this._delete = null;
      },

      _clearRenameError() {
        setFieldError(document.getElementById("version-rename-input"), document.getElementById("version-rename-error"), null);
      },

      // Close / 取消 / Esc: nothing was done; a version found missing reloads the list.
      _dismiss(dialog) {
        if (isDialogBusy(dialog)) return;
        if (dialog.id === "version-rename-dialog") {
          const mode = this._rename;
          this._rename = null;
          closeDialog(dialog);
          if (mode?.gone) mode.onGone?.();
        } else {
          this._delete = null;
          closeDialog(dialog);
        }
      },

      async _submitRename() {
        const mode = this._rename;
        const dialog = document.getElementById("version-rename-dialog");
        if (!mode || mode.gone || isDialogBusy(dialog)) return;
        const input = document.getElementById("version-rename-input");
        const error = document.getElementById("version-rename-error");
        const submit = document.getElementById("version-rename-submit");
        const name = input.value.trim();
        if (!name) {
          setFieldError(input, error, "uploadVersionRequired");
          input.focus();
          return;
        }
        if (name === mode.current) {
          this._rename = null;
          closeDialog(dialog);
          return;
        }
        this._clearRenameError();
        setDialogBusy(dialog, true, submit);
        try {
          await mode.submit(name);
        } catch (e) {
          if (this._rename !== mode) return;
          setDialogBusy(dialog, false);
          const key = versionRenameErrorKey(e);
          if (key === "versionNotFound") {
            mode.gone = true;
            setFieldError(input, error, key, [], { invalid: false });
            submit.disabled = true;
            document.getElementById("version-rename-cancel").focus();
          } else {
            setFieldError(input, error, key, key === "versionNameTaken" ? [name] : [], { invalid: key === "versionNameTaken" });
            input.focus();
          }
          return;
        }
        if (this._rename !== mode) return;
        this._rename = null;
        closeDialog(dialog, { returnFocus: mode.successFocus?.() ?? mode.returnFocus });
      },

      async _submitDelete() {
        const mode = this._delete;
        const dialog = document.getElementById("version-delete-dialog");
        if (!mode || isDialogBusy(dialog)) return;
        setDialogBusy(dialog, true, document.getElementById("version-delete-submit"));
        let failure = null;
        try {
          await mode.submit();
        } catch (e) {
          failure = e ?? new Error("delete failed");
        }
        if (this._delete !== mode) return;
        this._delete = null;
        // Focus goes back to the row's ⋯ first; onDone moves it on once the card
        // shows the result.
        closeDialog(dialog);
        mode.onDone?.(failure);
      },
    };
