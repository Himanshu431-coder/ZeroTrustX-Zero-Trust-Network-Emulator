"use strict";

const token = document.getElementById("token");
const reveal = document.getElementById("reveal");

function setVisible(visible) {
  token.type = visible ? "text" : "password";
  reveal.textContent = visible ? "Hide" : "Show";
  reveal.setAttribute("aria-label", reveal.textContent + " registration token");
}

reveal.addEventListener("click", () => setVisible(token.type === "password"));
reveal.hidden = false;
token.classList.add("with-toggle");

document.addEventListener("visibilitychange", () => {
  if (document.hidden) setVisible(false);
});
token.form.addEventListener("submit", () => setVisible(false));

function resetToken() {
  setVisible(false);
  token.value = "";
}

window.addEventListener("pagehide", resetToken);
window.addEventListener("pageshow", event => {
  if (event.persisted) resetToken();
});
