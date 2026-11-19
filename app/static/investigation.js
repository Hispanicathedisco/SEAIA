"use strict";

function resetPendingStates() {
  const overlay = document.querySelector("[data-investigation-overlay]");
  const investigationSubmit = document.querySelector("[data-investigation-submit]");
  const chatForm = document.querySelector("[data-chat-form]");
  const chatSubmit = document.querySelector("[data-chat-submit]");
  const chatPending = document.querySelector("[data-chat-pending]");

  document.body.classList.remove("investigation-running");
  if (overlay) overlay.hidden = true;
  if (investigationSubmit) {
    investigationSubmit.disabled = false;
    investigationSubmit.removeAttribute("aria-busy");
  }
  if (chatForm) chatForm.removeAttribute("aria-busy");
  if (chatSubmit) {
    chatSubmit.disabled = false;
    chatSubmit.removeAttribute("aria-disabled");
  }
  if (chatPending) chatPending.hidden = true;
}

// Browsers may restore a submitted page from their back/forward cache. Always
// clear transient UI state because the request has already finished or failed.
window.addEventListener("pageshow", resetPendingStates);

document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("[data-investigation-form]");
  const overlay = document.querySelector("[data-investigation-overlay]");
  const submit = document.querySelector("[data-investigation-submit]");

  if (!form || !overlay || !submit) {
    return;
  }

  form.addEventListener("submit", () => {
    submit.disabled = true;
    submit.setAttribute("aria-busy", "true");
    overlay.hidden = false;
    document.body.classList.add("investigation-running");

    const heading = overlay.querySelector("h2");
    if (heading) {
      heading.focus();
    }
  });
});

// Follow-up chat: a pending state that blocks repeated submission. It only toggles
// fixed server-rendered elements; it never inserts text or HTML into the page.
document.addEventListener("DOMContentLoaded", () => {
  const form = document.querySelector("[data-chat-form]");
  if (!form) {
    return;
  }
  const submit = form.querySelector("[data-chat-submit]");
  const pending = form.querySelector("[data-chat-pending]");
  let sent = false;
  form.addEventListener("submit", (event) => {
    if (sent) {
      event.preventDefault();
      return;
    }
    sent = true;
    form.setAttribute("aria-busy", "true");
    if (submit) {
      submit.disabled = true;
      submit.setAttribute("aria-disabled", "true");
    }
    if (pending) {
      pending.hidden = false;
    }
  });
});
