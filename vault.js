// Unlock page: derive the key from the passphrase, prove it by decrypting the manifest, store it, start the service worker.
import { decrypt, deriveKey, loadKey, saveKey } from "./keystore.js";

const form = document.getElementById("unlock");
const input = document.getElementById("pass");
const button = document.getElementById("go");
const status = document.getElementById("status");
const next = () => `app/${location.hash || ""}`;

async function getJson(path) {
  const r = await fetch(path, { cache: "no-cache" });
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r;
}

async function manifestOpens(key) {
  const r = await getJson("vault/manifest.bin");
  try {
    await decrypt(key, await r.arrayBuffer());
    return true;
  } catch {
    return false;
  }
}

async function enter() {
  if (!("serviceWorker" in navigator)) throw new Error("This browser can't run the private viewer (no service worker support).");
  await navigator.serviceWorker.register("sw.js", { scope: "./" });
  await navigator.serviceWorker.ready;
  location.replace(next());
}

// Already unlocked on this device? Go straight in.
(async () => {
  try {
    const saved = await loadKey();
    if (saved?.key && (await manifestOpens(saved.key))) {
      status.textContent = "Opening…";
      await enter();
    }
  } catch (e) {
    console.warn(e);
  }
})();

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  button.disabled = true;
  status.className = "status";
  status.textContent = "Checking…";
  try {
    const params = await (await getJson("vault/params.json")).json();
    const key = await deriveKey(input.value, params);
    if (!(await manifestOpens(key))) {
      status.className = "status error";
      status.textContent = "That passphrase didn't work.";
      button.disabled = false;
      input.select();
      return;
    }
    await saveKey(key, params.build);
    status.textContent = "Unlocked. Opening…";
    await enter();
  } catch (err) {
    status.className = "status error";
    status.textContent = err instanceof Error ? err.message : String(err);
    button.disabled = false;
  }
});
