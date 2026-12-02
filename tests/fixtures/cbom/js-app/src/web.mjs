// Browser/ESM fixture: WebCrypto through the global, crypto-js. No real key material.
import CryptoJS from 'crypto-js';
import SHA256 from 'crypto-js/sha256';

export async function makeKeys(raw, data) {
  const rsa = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['encrypt', 'decrypt']);
  const aes = await globalThis.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const mac = await window.crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: { name: 'SHA-1' } }, false, ['sign']);
  const fp = await crypto.subtle.digest('SHA-1', data);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { rsa, aes, mac, fp, iv };
}

export function legacy(msg, key) {
  const ct = CryptoJS.AES.encrypt(msg, key, { mode: CryptoJS.mode.ECB });
  const tag = CryptoJS.HmacSHA1(msg, key);
  return [ct, tag, SHA256(msg)];
}

// An unrelated `.subtle` property is not WebCrypto.
const theme = { subtle: { digest() { return 'SHA-1'; } } };
theme.subtle.digest('SHA-1');
