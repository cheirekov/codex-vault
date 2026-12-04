"use strict";

const enroll = location.pathname === "/enroll";
const ticket = location.hash.slice(1);
if (ticket) history.replaceState(null, "", location.pathname);

const button = document.querySelector("#approve");
const details = document.querySelector("#details");
const status = document.querySelector("#status");
const windowChoice = document.querySelector("#window");
const minutes = document.querySelector("#minutes");
const methodPicker = document.querySelector("#method-picker");
const method = document.querySelector("#method");
const authenticatorFields = document.querySelector("#authenticator-fields");
const password = document.querySelector("#password");
const code = document.querySelector("#code");
let mobile = false;

function updateMethod() {
  const useAuthenticator = method.value === "totp";
  authenticatorFields.hidden = !useAuthenticator;
  button.textContent = useAuthenticator ? "Approve with authenticator"
    : mobile ? "Approve with passkey" : "Approve with security key";
}

function checkWebAuthn() {
  if (!window.isSecureContext || !window.PublicKeyCredential ||
      !PublicKeyCredential.parseRequestOptionsFromJSON ||
      !PublicKeyCredential.parseCreationOptionsFromJSON) {
    throw new Error("This browser does not support the required WebAuthn interface.");
  }
}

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
    const methods = [];
    if (approval.security_key) methods.push(new Option(mobile ? "Passkey" : "Security key", "key"));
    if (approval.authenticator) methods.push(new Option("Master password + authenticator code", "totp"));
    method.replaceChildren(...methods);
    methodPicker.hidden = methods.length < 2;
    updateMethod();
    button.disabled = false;
    return;
  }
  button.hidden = true;
  windowChoice.hidden = true;
  methodPicker.hidden = true;
  authenticatorFields.hidden = true;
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

async function finishApproval(route, fields) {
  status.textContent = "Verifying approval and opening Vault…";
  let result;
  try {
    result = await post(route, fields);
  } catch (error) {
    result = await post("/approve/details");
    if (result.status === "pending" || result.status === "failed") throw error;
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
  if (enroll) {
    checkWebAuthn();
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

method.addEventListener("change", updateMethod);

button.addEventListener("click", async () => {
  button.disabled = true;
  minutes.disabled = true;
  method.disabled = true;
  try {
    if (!enroll && method.value === "totp") {
      if (!password.value || !/^[0-9]{6}$/.test(code.value)) {
        throw new Error("Enter the Vault master password and a six-digit code.");
      }
      const fields = {password: password.value, code: code.value, minutes: Number(minutes.value)};
      password.value = "";
      code.value = "";
      await finishApproval("/approve/totp", fields);
      return;
    }
    checkWebAuthn();
    status.textContent = mobile ? "Waiting for passkey…" : "Waiting for security key…";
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
      await finishApproval("/approve/finish", {credential: data});
    }
  } catch (error) {
    status.textContent = error.message || "Approval was interrupted.";
    button.disabled = false;
    minutes.disabled = false;
    method.disabled = false;
  }
});

start().catch(error => { status.textContent = error.message; });
