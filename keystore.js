// Shared by the unlock page and the service worker: key derivation, decryption, and the on-device key store.
// The AES key is stored as a non-extractable CryptoKey in IndexedDB: it can decrypt here but can't be read out.

export const DB = "console-workspace-vault";

export function b64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function deriveKey(passphrase, params) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: b64(params.salt), iterations: params.iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
}

// Blob layout: 12-byte IV followed by AES-GCM ciphertext+tag.
export async function decrypt(key, buf) {
  const bytes = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, key, bytes.slice(12));
}

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore("keys");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const t = db.transaction("keys", mode);
      const r = fn(t.objectStore("keys"));
      t.oncomplete = () => resolve(r?.result);
      t.onerror = () => reject(t.error);
    });
  } finally {
    db.close(); // never hold the database open, so Lock can delete it
  }
}

export const saveKey = (key, build) => tx("readwrite", (s) => s.put({ key, build }, "current"));
export const loadKey = () => tx("readonly", (s) => s.get("current"));
export const clearKey = () => tx("readwrite", (s) => s.delete("current"));
