"use strict";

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
