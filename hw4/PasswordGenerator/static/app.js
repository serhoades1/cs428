"use strict";
/*
 * app.ts - frontend for the password generator.
 * It reads the options from the UI, asks the Python backend to generate the
 * secret, and shows the result plus a live strength bar. All generation happens
 * on the backend; the frontend only collects options and displays the output.
 * The Vault tab saves generated passwords to an encrypted store on the backend.
 */
const $ = (id) => document.getElementById(id);
const output = $("output");
const strengthEl = $("strength");
const entropyEl = $("entropy");
const barFill = $("barFill");
let mode = "random";
let pendingBiometricLink = null;
const COLORS = {
    Weak: "var(--weak)", Medium: "var(--medium)", Strong: "var(--strong)",
};
function render(data) {
    if (data.error) {
        output.value = data.error;
        return;
    }
    output.value = data.password;
    strengthEl.textContent = data.strength;
    strengthEl.style.color = COLORS[data.strength];
    entropyEl.textContent = `Entropy: ${data.entropy} bits`;
    const pct = Math.min(100, (data.entropy / 128) * 100); // 128 bits = full bar
    barFill.style.width = pct + "%";
    barFill.style.background = COLORS[data.strength];
}
async function post(url, body) {
    const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });
    return res.json();
}
function checked(id) { return ($(id).checked); }
function num(id) { return parseInt($(id).value, 10); }
function val(id) { return $(id).value; }
function decodeBase64Url(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
function encodeBase64Url(value) {
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function credentialJSON(credential) {
    const response = credential.response;
    const json = {
        id: credential.id,
        rawId: encodeBase64Url(credential.rawId),
        type: credential.type,
        response: {
            clientDataJSON: encodeBase64Url(response.clientDataJSON),
        },
    };
    if (response.attestationObject) {
        json.response.attestationObject = encodeBase64Url(response.attestationObject);
    }
    if (response.authenticatorData) {
        json.response.authenticatorData = encodeBase64Url(response.authenticatorData);
        json.response.signature = encodeBase64Url(response.signature);
        if (response.userHandle) {
            json.response.userHandle = encodeBase64Url(response.userHandle);
        }
    }
    if (response.getTransports) {
        json.response.transports = response.getTransports();
    }
    return json;
}
async function deriveBiometricKey(prfOutput, salt, usages) {
    const material = await crypto.subtle.importKey("raw", prfOutput, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: new TextEncoder().encode("password-vault-master-v1"),
    }, material, { name: "AES-GCM", length: 256 }, false, usages);
}
async function encryptMaster(master, prfOutput, salt) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveBiometricKey(prfOutput, salt, ["encrypt"]);
    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        new TextEncoder().encode(master),
    );
    return { iv: encodeBase64Url(iv), ciphertext: encodeBase64Url(ciphertext) };
}
async function decryptMaster(wrapped, prfOutput, salt) {
    const key = await deriveBiometricKey(prfOutput, salt, ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: decodeBase64Url(wrapped.iv) },
        key,
        decodeBase64Url(wrapped.ciphertext),
    );
    return new TextDecoder().decode(plaintext);
}
async function generate() {
    if (mode === "random") {
        const data = await post("/api/generate", {
            length: num("length"),
            upper: checked("upper"),
            lower: checked("lower"),
            digits: checked("digits"),
            symbols: checked("symbols"),
            avoidAmbiguous: checked("avoidAmbiguous"),
        });
        render(data);
    }
    else if (mode === "phrase") {
        const data = await post("/api/passphrase", {
            words: num("words"),
            separator: val("separator") || "-",
            capitalize: checked("capitalize"),
            addNumber: checked("addNumber"),
        });
        render(data);
    }
    // vault mode never regenerates; it keeps whatever password is in the box.
}
// keep at least one character type selected in random mode
function guardTypes(changed) {
    const types = ["upper", "lower", "digits", "symbols"];
    if (!types.some(checked)) {
        $(changed).checked = true;
    }
}
// ----- Vault -----
function vaultMsg(text, kind) {
    const el = $("vmsg");
    el.textContent = text;
    el.className = kind;
}
function renderVault(entries) {
    const list = $("vlist");
    list.innerHTML = "";
    if (entries.length === 0) {
        list.innerHTML = `<p class="sub">No saved passwords yet.</p>`;
        return;
    }
    for (const e of entries) {
        const row = document.createElement("div");
        row.className = "vrow";
        const left = document.createElement("div");
        left.innerHTML = `<div class="vlabel"></div><div class="vpw"></div>`;
        left.querySelector(".vlabel").textContent = e.label;
        left.querySelector(".vpw").textContent = e.password;
        const date = document.createElement("div");
        date.className = "vdate";
        date.textContent = e.created;
        row.appendChild(left);
        row.appendChild(date);
        list.appendChild(row);
    }
}
function setVaultUnlocked(unlocked) {
    $("vlist").classList.toggle("hidden", !unlocked);
    $("vlock").classList.toggle("hidden", !unlocked);
}
function vaultLock() {
    renderVault([]);
    setVaultUnlocked(false);
    pendingBiometricLink = null;
    $("vFaceContinue").classList.add("hidden");
    $("master").value = "";
    vaultMsg("Vault locked.", "ok");
}
async function vaultSave() {
    const master = val("master");
    const label = val("vlabel").trim();
    const password = output.value;
    if (!master) {
        vaultMsg("Enter a master password first.", "err");
        return;
    }
    if (!label) {
        vaultMsg("Give this password a label (e.g. Gmail).", "err");
        return;
    }
    if (!password) {
        vaultMsg("Generate a password first (Random or Passphrase tab).", "err");
        return;
    }
    const data = await post("/api/vault/save", { master, label, password });
    if (data.error) {
        vaultMsg(data.error, "err");
        return;
    }
    vaultMsg(`Saved "${label}" (encrypted). Vault now holds ${data.count}.`, "ok");
    $("vlabel").value = "";
}
async function vaultUnlockWithMaster(master) {
    if (!master) {
        vaultMsg("Enter your master password.", "err");
        return;
    }
    const data = await post("/api/vault/unlock", { master });
    if (data.error) {
        vaultMsg(data.error, "err");
        renderVault([]);
        setVaultUnlocked(false);
        return;
    }
    const entries = data.entries || [];
    vaultMsg(`Unlocked. ${entries.length} saved password(s) decrypted.`, "ok");
    renderVault(entries);
    setVaultUnlocked(true);
    pendingBiometricLink = null;
    $("vFaceContinue").classList.add("hidden");
}
async function vaultUnlock() {
    await vaultUnlockWithMaster(val("master"));
}
async function biometricAuthenticate(masterForEnrollment) {
    const options = await post("/api/vault/biometric/auth/options", {});
    if (options.error) {
        throw new Error(options.error);
    }
    const salt = decodeBase64Url(options.prfSalt);
    delete options.prfSalt;
    options.challenge = decodeBase64Url(options.challenge);
    options.allowCredentials = (options.allowCredentials || []).map((item) => ({
        ...item,
        id: decodeBase64Url(item.id),
    }));
    const credential = await navigator.credentials.get({
        publicKey: options,
        extensions: { prf: { eval: { first: salt } } },
    });
    if (!credential) {
        throw new Error("Biometric verification was cancelled.");
    }
    const extensionResults = credential.getClientExtensionResults();
    const prfResult = extensionResults.prf && extensionResults.prf.results;
    if (!prfResult || !prfResult.first) {
        throw new Error("This authenticator does not support secure biometric vault unlock. Use your master password instead.");
    }
    const result = await post("/api/vault/biometric/auth/verify", {
        credential: credentialJSON(credential),
    });
    if (result.error) {
        throw new Error(result.error);
    }
    if (!result.wrappedMaster) {
        pendingBiometricLink = { prfOutput: prfResult.first, salt };
        if (!masterForEnrollment) {
            return null;
        }
        return completeBiometricLink(masterForEnrollment);
    }
    try {
        return await decryptMaster(result.wrappedMaster, prfResult.first, salt);
    } catch (error) {
        throw new Error("Could not unlock the saved master password with this authenticator. Use your master password or re-enable biometric login.");
    }
}
async function completeBiometricLink(master) {
    const verifiedMaster = await post("/api/vault/biometric/pair/verify-master", { master });
    if (verifiedMaster.error) {
        throw new Error(verifiedMaster.error);
    }
    const wrappedMaster = await encryptMaster(
        master,
        pendingBiometricLink.prfOutput,
        pendingBiometricLink.salt,
    );
    const stored = await post("/api/vault/biometric/store", { wrappedMaster });
    if (stored.error) {
        pendingBiometricLink = null;
        throw new Error(stored.error);
    }
    pendingBiometricLink = null;
    return master;
}
async function enrollBiometric() {
    const master = val("master");
    if (!window.PublicKeyCredential || !navigator.credentials || !crypto.subtle) {
        throw new Error("This browser does not support secure biometric login. Use your master password instead.");
    }
    const options = await post("/api/vault/biometric/register/options", { master });
    if (options.error) {
        throw new Error(options.error);
    }
    options.challenge = decodeBase64Url(options.challenge);
    options.user.id = decodeBase64Url(options.user.id);
    options.excludeCredentials = (options.excludeCredentials || []).map((item) => ({
        ...item,
        id: decodeBase64Url(item.id),
    }));
    const credential = await navigator.credentials.create({ publicKey: options });
    if (!credential) {
        throw new Error("Biometric registration was cancelled.");
    }
    const registered = await post("/api/vault/biometric/register/verify", {
        credential: credentialJSON(credential),
    });
    if (registered.error) {
        throw new Error(registered.error);
    }
    await refreshBiometricStatus();
}
async function vaultEnableBiometric() {
    try {
        await enrollBiometric();
        vaultMsg("Face ID is registered. The first unlock also needs the master password once to link this vault.", "ok");
    } catch (error) {
        vaultMsg(error.message || "Could not set up biometric login. Use your master password instead.", "err");
    }
}
async function vaultUnlockBiometric() {
    try {
        let status = await refreshBiometricStatus();
        if (!status.registered) {
            await enrollBiometric();
            status = await refreshBiometricStatus();
        }
        const master = await biometricAuthenticate(status.enabled ? "" : val("master"));
        if (!master) {
            setVaultUnlocked(false);
            $("vFaceContinue").classList.remove("hidden");
            vaultMsg("Face ID verified. Enter your master password once to link this existing vault, then finish the unlock.", "ok");
            renderVault([]);
            return;
        }
        await vaultUnlockWithMaster(master);
    } catch (error) {
        vaultMsg(error.message || "Biometric unlock failed. You can use your master password instead.", "err");
        renderVault([]);
        setVaultUnlocked(false);
        $("vFaceContinue").classList.toggle("hidden", !pendingBiometricLink);
    }
}
async function vaultFinishBiometricLink() {
    if (!pendingBiometricLink) {
        $("vFaceContinue").classList.add("hidden");
        vaultMsg("Click Unlock with Face ID to start biometric authentication.", "err");
        return;
    }
    const master = val("master");
    if (!master) {
        vaultMsg("Enter your master password once to link this vault.", "err");
        return;
    }
    try {
        const linkedMaster = await completeBiometricLink(master);
        $("vFaceContinue").classList.add("hidden");
        await refreshBiometricStatus();
        await vaultUnlockWithMaster(linkedMaster);
    } catch (error) {
        vaultMsg(error.message || "Could not link Face ID to this vault.", "err");
        $("vFaceContinue").classList.toggle("hidden", !pendingBiometricLink);
    }
}
async function refreshBiometricStatus() {
    const response = await fetch("/api/vault/biometric/status");
    const status = await response.json();
    $("vFaceUnlock").disabled = false;
    $("vFaceEnroll").textContent = status.registered
        ? "Replace Face ID / device"
        : "Set up Face ID / device biometrics";
    return status;
}
function wireUp() {
    ($("length")).addEventListener("input", () => {
        $("lengthVal").textContent = val("length");
        generate();
    });
    ($("words")).addEventListener("input", () => {
        $("wordsVal").textContent = val("words");
        generate();
    });
    ["upper", "lower", "digits", "symbols", "avoidAmbiguous"].forEach((id) => $(id).addEventListener("change", () => { guardTypes(id); generate(); }));
    ["capitalize", "addNumber"].forEach((id) => $(id).addEventListener("change", generate));
    $("separator").addEventListener("input", generate);
    $("regen").addEventListener("click", generate);
    $("copy").addEventListener("click", async () => {
        await navigator.clipboard.writeText(output.value);
        const b = $("copy");
        b.textContent = "Copied!";
        setTimeout(() => { b.textContent = "Copy"; }, 1200);
    });
    $("tabRandom").addEventListener("click", () => setMode("random"));
    $("tabPhrase").addEventListener("click", () => setMode("phrase"));
    $("tabVault").addEventListener("click", () => setMode("vault"));
    $("vsave").addEventListener("click", vaultSave);
    $("vunlock").addEventListener("click", vaultUnlock);
    $("vFaceEnroll").addEventListener("click", vaultEnableBiometric);
    $("vFaceUnlock").addEventListener("click", vaultUnlockBiometric);
    $("vFaceContinue").addEventListener("click", vaultFinishBiometricLink);
    $("vlock").addEventListener("click", vaultLock);
}
function setMode(m) {
    mode = m;
    $("tabRandom").classList.toggle("active", m === "random");
    $("tabPhrase").classList.toggle("active", m === "phrase");
    $("tabVault").classList.toggle("active", m === "vault");
    $("randomControls").classList.toggle("hidden", m !== "random");
    $("phraseControls").classList.toggle("hidden", m !== "phrase");
    $("vaultControls").classList.toggle("hidden", m !== "vault");
    if (m !== "vault") {
        generate();
    } // vault keeps the current password
}
wireUp();
generate();
refreshBiometricStatus();
