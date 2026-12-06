"use strict";

const enroll = location.pathname === "/enroll";
const ticket = location.hash.slice(1);
if (ticket) history.replaceState(null, "", location.pathname);

const button = document.querySelector("#approve");
const details = document.querySelector("#details");
const status = document.querySelector("#status");
const windowChoice = document.querySelector("#window");
const minutes = document.querySelector("#minutes");
let mobile = false;

async function post(route, fields = {}) {
  const response = await fetch(route, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ticket, ...fields}),
    signal: enroll ? undefined : AbortSignal.timeout(8000),
  });
  const reply = await response.json();
  if (!reply.ok) throw new Error(reply.error);
  return reply.result;
}

async function showApproval(approval) {
  if (approval.status === "pending") {
    mobile = approval.mobile;
    details.textContent = `${approval.instance} is requesting Vault access.`;
    minutes.replaceChildren(...approval.choices.map(value =>
      new Option(`${value} minutes`, value, value === approval.minutes, value === approval.minutes)));
    windowChoice.hidden = false;
    if (mobile) button.textContent = "Approve with passkey";
    button.disabled = false;
    return;
  }
  button.hidden = true;
  windowChoice.hidden = true;
  const deadline = performance.now() + 120000;
  while (approval.status === "processing" && performance.now() < deadline) {
    status.textContent = "Verifying approval and opening Vault…";
    await new Promise(resolve => setTimeout(resolve, 1000));
    approval = await post("/approve/details");
  }
  if (approval.status === "approved") {
    status.textContent = "Access approved. Return to Codex.";
  } else if (approval.status === "failed") {
    status.textContent = "Vault could not unlock. Request a new link in Codex.";
  } else {
    status.textContent = "Vault is still processing the request. Check the status in Codex.";
  }
}

async function finishApproval(data) {
  status.textContent = "Verifying approval and opening Vault…";
  let result;
  try {
    result = await post("/approve/finish", {credential: data});
  } catch (error) {
    result = await post("/approve/details");
    if (result.status === "pending") throw error;
  }
  await showApproval(result);
}

async function start() {
  if (!ticket) throw new Error("Approval is missing. Open the link again.");
  const approval = enroll ? null : await post("/approve/details");
  if (approval && approval.status !== "pending") {
    await showApproval(approval);
    return;
  }
  if (!window.isSecureContext || !window.PublicKeyCredential ||
      !PublicKeyCredential.parseRequestOptionsFromJSON ||
      !PublicKeyCredential.parseCreationOptionsFromJSON) {
    throw new Error("This browser does not support the required WebAuthn interface.");
  }
  if (enroll) {
    const config = await post("/enroll/details");
    mobile = config.mobile;
    document.querySelector("#title").textContent = mobile
      ? "Enroll a Codex Vault passkey"
      : "Enroll a Codex Vault security key";
    if (mobile) {
      details.textContent = "Choose your phone passkey provider. Enrollment can ask for two confirmations.";
      button.textContent = "Enroll passkey";
    } else {
      details.textContent = "Choose your external security key. Enrollment can ask for two confirmations.";
      button.textContent = "Enroll security key";
    }
    button.disabled = false;
  } else {
    await showApproval(approval);
  }
}

button.addEventListener("click", async () => {
  button.disabled = true;
  minutes.disabled = true;
  status.textContent = mobile ? "Waiting for passkey…" : "Waiting for security key…";
  try {
    let options;
    if (enroll) {
      const registration = await post("/enroll/start");
      const credential = await navigator.credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(registration.publicKey),
      });
      if (mobile && !credential.getClientExtensionResults().prf?.enabled) {
        throw new Error("This passkey does not support WebAuthn PRF. Try another provider or browser.");
      }
      options = await post("/enroll/register", {credential: credential.toJSON()});
    } else {
      options = await post("/approve/start", {minutes: Number(minutes.value)});
    }
    const assertion = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey),
    });
    const raw = assertion.getClientExtensionResults().prf?.results?.first;
    if (!raw) {
      throw new Error("WebAuthn PRF is unavailable. Use a compatible FIDO2 key and browser.");
    }
    const encoded = btoa(String.fromCharCode(...new Uint8Array(raw)))
      .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
    const data = assertion.toJSON();
    data.clientExtensionResults = {prf: {results: {first: encoded}}};
    if (enroll) {
      await post("/enroll/finish", {credential: data});
      status.textContent = mobile ? "Passkey enrolled. Return to the terminal."
        : "Security key enrolled. Return to the terminal.";
    } else {
      await finishApproval(data);
    }
  } catch (error) {
    status.textContent = error.message || "Approval was interrupted.";
    button.disabled = false;
    minutes.disabled = false;
  }
});

start().catch(error => { status.textContent = error.message; });
