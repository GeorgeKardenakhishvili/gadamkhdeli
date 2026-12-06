/** IndexedDB persistence for the non-extractable Ed25519 key pair. Browser only. */
const DB = "gadamkhdeli-keys";
const STORE = "keys";
const ID = "user-ed25519";

export interface StoredKey {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  keyId?: string;
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function loadKey(): Promise<StoredKey | null> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const r = db.transaction(STORE).objectStore(STORE).get(ID);
    r.onsuccess = () => resolve((r.result as StoredKey | undefined) ?? null);
    r.onerror = () => reject(r.error);
  });
}

export async function saveKey(k: StoredKey): Promise<void> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, "readwrite");
    tx.objectStore(STORE).put(k, ID);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
