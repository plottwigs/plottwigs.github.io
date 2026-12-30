// Locks and unlocks parts of a hunt. The same file runs in the browser and in Node.
// Good enough for a free hunt. For a prize worth money the check must run on a server: anyone can take a page apart.
const Lock = (() => {
  const text = new TextEncoder(), ROUNDS = 150000;
  const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))), raw = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const key = async (secret, salt) => crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ROUNDS },
    await crypto.subtle.importKey('raw', text.encode(secret), 'PBKDF2', false, ['deriveKey']), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  // "Kraków", "krakow " and "KRAKOW" are the same answer
  const plain = s => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');
  async function seal(value, secret) {
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    return [b64(salt), b64(iv), b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(secret, salt), text.encode(JSON.stringify(value))))];
  }
  async function open(box, secret) { // null when the secret is wrong
    try { return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw(box[1]) }, await key(secret, raw(box[0])), raw(box[2])))); } catch { return null; }
  }
  // Player codes: four random signs and a fifth that catches typing mistakes. The code alone decides which version of the hunt you get,
  // so it also works on another device. No 0, O, 1 or I, they look alike.
  const SIGNS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', sum = s => [...s].reduce((n, c) => (n * 31 + SIGNS.indexOf(c) + 7) % 32, 5), mix = s => [...s].reduce((n, c) => (n * 131 + SIGNS.indexOf(c) + 7) % 1048573, 5);
  const newCode = () => { const s = [...crypto.getRandomValues(new Uint8Array(4))].map(n => SIGNS[n % 32]).join(''); return s + SIGNS[sum(s)]; };
  const readCode = t => { const s = String(t).toUpperCase().replace(/[^A-Z0-9]/g, ''); return s.length === 5 && [...s].every(c => SIGNS.includes(c)) && SIGNS[sum(s.slice(0, 4))] === s[4] ? s : null; };
  const versionOf = (code, versions) => mix(code.slice(0, 4)) % versions;
  return { seal, open, plain, newCode, readCode, versionOf };
})();
if (typeof module !== 'undefined') module.exports = Lock;
