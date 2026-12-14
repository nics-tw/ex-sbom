// SPDX-License-Identifier: MIT

import { localizeText, showFailure } from "./dom.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // DIALOG — small helpers for native <dialog> elements opened with showModal()
    // (the page behind becomes inert, so focus stays in the dialog). The owner
    // supplies the markup (.app-dialog: header with title and close button, body,
    // footer) and decides what each button does. Behaviour kept here:
    // - open: focus goes to the given element; Esc, like the close button, closes
    //   through the owner's onClose, which runs once;
    // - close: focus returns to the element given at open (or to returnFocus);
    // - busy: every control is disabled, the submit button shows the spinner and
    //   Esc is ignored until the request finishes;
    // - field errors: the message is shown under the field, the field is marked
    //   invalid and described by it.
    // ═══════════════════════════════════════════════════════════════════════════

    const dialogStates = new WeakMap();
    const dialogsWithCancel = new WeakMap();

    export function openDialog(dialog, { focus, returnFocus, onClose } = {}) {
      const state = { returnFocus, onClose, busy: false };
      dialogStates.set(dialog, state);
      if (!dialogsWithCancel.has(dialog)) {
        dialogsWithCancel.set(dialog, true);
        dialog.addEventListener("cancel", event => {
          event.preventDefault();
          const current = dialogStates.get(dialog);
          if (current && !current.busy) (current.onClose ?? (() => closeDialog(dialog)))();
        });
      }
      if (!dialog.open) dialog.showModal();
      focus?.focus();
    }

    export function closeDialog(dialog, { returnFocus } = {}) {
      const state = dialogStates.get(dialog);
      setDialogBusy(dialog, false);
      dialogStates.delete(dialog);
      if (dialog.open) dialog.close();
      const target = returnFocus ?? state?.returnFocus;
      if (target?.isConnected !== false) target?.focus?.();
    }

    export function isDialogBusy(dialog) {
      return Boolean(dialogStates.get(dialog)?.busy);
    }

    // Disables every control of the dialog while a request runs; `submit` gets
    // the spinner. Controls disabled for another reason stay disabled afterwards.
    export function setDialogBusy(dialog, busy, submit = null) {
      const state = dialogStates.get(dialog);
      if (state) state.busy = busy;
      const controls = dialog.querySelectorAll?.("button, input, select, textarea") ?? [];
      for (const control of controls) {
        if (busy) {
          if (!control.disabled) {
            control.dataset.busyDisabled = "";
            control.disabled = true;
          }
        } else if (control.dataset.busyDisabled !== undefined) {
          delete control.dataset.busyDisabled;
          control.disabled = false;
        }
      }
      if (busy) {
        submit?.classList.add("control-busy");
        if (state) state.busyButton = submit;
      } else if (state?.busyButton) {
        state.busyButton.classList.remove("control-busy");
        state.busyButton = null;
      }
      dialog.setAttribute?.("aria-busy", String(busy));
    }

    // Shows (an i18n key, or a failed request's { text, key } from
    // failureMessage) or clears (null) the message of a field. `invalid` marks the
    // field itself as wrong; a message about the whole action leaves it unmarked.
    export function setFieldError(field, message, key = null, args = [], { invalid = true } = {}) {
      if (!key) {
        message.hidden = true;
        message.textContent = "";
        delete message.dataset.i18n;
        delete message.dataset.i18nArgs;
        field?.removeAttribute("aria-invalid");
        describeBy(field, message.id, false);
        return;
      }
      if (typeof key === "object") showFailure(message, key, ...args);
      else localizeText(message, key, ...args);
      message.hidden = false;
      if (field) {
        if (invalid) field.setAttribute("aria-invalid", "true");
        else field.removeAttribute("aria-invalid");
        describeBy(field, message.id, true);
      }
    }

    // A hidden message would still be read as the field's description, so the
    // reference is added only while the message shows.
    function describeBy(field, id, on) {
      if (!field || !id) return;
      const ids = (field.getAttribute("aria-describedby") || "").split(/\s+/).filter(x => x && x !== id);
      if (on) ids.push(id);
      if (ids.length) field.setAttribute("aria-describedby", ids.join(" "));
      else field.removeAttribute("aria-describedby");
    }
