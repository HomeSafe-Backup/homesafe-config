// Web-standard helpers only (no node: imports), so the same code runs in Cloudflare Workers and in Node 20+ tests.
const enc = new TextEncoder();
export const utf8 = s => enc.encode(s);
export const b64 = bytes => { let s = ''; const u = new Uint8Array(bytes); for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000)); return btoa(s); };
export const b64u = bytes => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const fromB64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
export const pemToDer = pem => fromB64(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''));
export const randomBytes = n => crypto.getRandomValues(new Uint8Array(n));
export const hex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');
export const sha256 = async s => new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(s)));
export const sha256hex = async s => hex(await sha256(s));
/** Compares two strings through their SHA-256 digests so timing does not reveal where they differ. */
export const sameSecret = async (a, b) => { const [x, y] = await Promise.all([sha256(a), sha256(b)]); let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i]; return d === 0; };
/** Uniform 6-digit code (rejection sampling, no modulo bias). */
export const randomCode = () => { const u = new Uint32Array(1); do crypto.getRandomValues(u); while (u[0] >= 4294000000); return String(u[0] % 1000000).padStart(6, '0'); };
export const fail = (status, message) => Object.assign(new Error(message), { status });
