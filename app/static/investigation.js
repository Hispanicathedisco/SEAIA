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
