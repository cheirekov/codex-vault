"use strict";

const form = document.getElementById("approve");
const status = document.getElementById("status");
const password = document.getElementById("password");
const code = document.getElementById("code");
const encoder = new TextEncoder();
const [ticket, fingerprint, extra] = location.hash.slice(1).split(".");
history.replaceState(null, "", "/approve");
let brokerKey;

function base64url(bytes) {
    return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-")
        .replace(/\//g, "_").replace(/=+$/, "");
}

function decode(text) {
    return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
}

async function post(operation, body = {}) {
    const response = await fetch("/v1/browser/" + operation, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ticket, ...body}),
        redirect: "error",
    });
    const output = await response.json();
    if (!response.ok && response.status !== 404) throw new Error("Approval unavailable");
    return output;
}

async function encryptedApproval(minutes) {
    const key = await crypto.subtle.generateKey({name: "AES-GCM", length: 256}, true, ["encrypt"]);
    const protectedHeader = base64url(encoder.encode(JSON.stringify({
        alg: "RSA-OAEP-256", enc: "A256GCM", kid: fingerprint, request: ticket,
    })));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const input = encoder.encode(JSON.stringify({minutes, password: password.value, code: code.value}));
    password.value = "";
    code.value = "";
    try {
        const wrapped = await crypto.subtle.encrypt({name: "RSA-OAEP"}, brokerKey,
            await crypto.subtle.exportKey("raw", key));
        const encrypted = new Uint8Array(await crypto.subtle.encrypt({
            name: "AES-GCM", iv: nonce, additionalData: encoder.encode(protectedHeader), tagLength: 128,
        }, key, input));
        return [protectedHeader, base64url(wrapped), base64url(nonce),
            base64url(encrypted.slice(0, -16)), base64url(encrypted.slice(-16))].join(".");
    } finally {
        input.fill(0);
    }
}

function show(result) {
    status.textContent = ({
        approved: "Достъпът е одобрен. Върни се в Codex.",
        failed: "Брокерът не прие заявката. Провери паролата и използвай нов код.",
        expired: "Заявката е изтекла. Поискай нов линк в Codex.",
    })[result] || "Изчакване на Codex…";
}

async function start() {
    if (!isSecureContext || extra !== undefined ||
        !/^[A-Za-z0-9_-]{43}$/.test(ticket) || !/^[A-Za-z0-9_-]{43}$/.test(fingerprint)) {
        show("expired");
        return;
    }
    const details = await post("details");
    if (details.status !== "pending") {
        show(details.status);
        return;
    }
    const key = decode(details.key);
    if (base64url(await crypto.subtle.digest("SHA-256", key)) !== fingerprint) {
        status.textContent = "Ключът на брокера не съвпада. Поискай нов линк в Codex.";
        return;
    }
    brokerKey = await crypto.subtle.importKey("spki", key, {name: "RSA-OAEP", hash: "SHA-256"},
        false, ["encrypt"]);
    document.getElementById("device").textContent = details.device + " · " + details.instance;
    form.hidden = false;
    status.textContent = "";
}

form.addEventListener("submit", async event => {
    event.preventDefault();
    form.querySelector("button").disabled = true;
    try {
        const envelope = await encryptedApproval(Number(document.getElementById("minutes").value));
        form.hidden = true;
        const reply = await post("approve", {envelope});
        if (reply.status === "expired") {
            show("expired");
            return;
        }
        show("queued");
        for (let attempt = 0; attempt < 120; attempt++) {
            await new Promise(resolve => setTimeout(resolve, 1000));
            const result = await post("details");
            if (["approved", "failed", "expired"].includes(result.status)) {
                show(result.status);
                return;
            }
        }
        show("expired");
    } catch {
        form.hidden = true;
        status.textContent = "Връзката прекъсна. Провери статуса в Codex.";
    }
});

start().catch(() => { status.textContent = "Страницата за одобрение е недостъпна."; });
