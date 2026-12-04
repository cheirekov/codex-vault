"use strict";

const ticket = location.hash.slice(1);
if (ticket) history.replaceState(null, "", "/connect");
const form = document.querySelector("#setup");
const status = document.querySelector("#status");
const submit = form.querySelector("button");

if (!ticket) {
  submit.disabled = true;
  status.textContent = "Open the setup link from your terminal.";
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  submit.disabled = true;
  try {
    const server = form.elements.server.value.trim();
    const response = await fetch("/connect", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ticket, server}),
      signal: AbortSignal.timeout(8000),
    });
    const result = await response.json();
    if (!result.ok) throw new Error(result.error);
    form.hidden = true;
    status.textContent = "Address saved for setup. Return to your terminal to sign in and enroll your security key.";
  } catch (error) {
    status.textContent = error.message || "Setup was interrupted.";
    submit.disabled = false;
  }
});
