/**
 * CipherDrop Web Crypto API Utilities (AES-256-GCM)
 * Zero-Knowledge Client Cryptography Module
 */

const btoaFn = (str) => (typeof window !== 'undefined' ? window.btoa(str) : globalThis.btoa(str));
const atobFn = (str) => (typeof window !== 'undefined' ? window.atob(str) : globalThis.atob(str));

/**
 * Encode an ArrayBuffer or Uint8Array to a Base64URL string (no padding, url-safe chars)
 * @param {ArrayBuffer|Uint8Array} buffer
 * @returns {string}
 */
export function bufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoaFn(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

/**
 * Decode a Base64URL string back into an ArrayBuffer
 * @param {string} base64Url
 * @returns {ArrayBuffer}
 */
export function base64UrlToBuffer(base64Url) {
  let base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
  while (base64.length % 4 !== 0) {
    base64 += '=';
  }
  const binary = atobFn(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Encrypt plaintext secret in the browser using AES-256-GCM.
 * The server will never receive the plaintext or the generated key.
 * 
 * @param {string} plaintext
 * @returns {Promise<{ encryptedData: string, iv: string, keyFragment: string }>}
 */
export async function encryptSecret(plaintext) {
  const cryptoObj = typeof window !== 'undefined' ? window.crypto : globalThis.crypto;

  // 1. Generate a random 256-bit AES-GCM key (extractable: true to serialize into URL hash)
  const key = await cryptoObj.subtle.generateKey(
    {
      name: 'AES-GCM',
      length: 256
    },
    true,
    ['encrypt', 'decrypt']
  );

  // 2. Generate a 12-byte (96-bit) random IV (recommended size for AES-GCM)
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));

  // 3. UTF-8 encode plaintext
  const encoder = new TextEncoder();
  const encodedData = encoder.encode(plaintext);

  // 4. Encrypt with AES-GCM
  const ciphertextBuffer = await cryptoObj.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv
    },
    key,
    encodedData
  );

  // 5. Export raw key bytes and format as Base64URL for hash fragment
  const rawKeyBuffer = await cryptoObj.subtle.exportKey('raw', key);

  return {
    encryptedData: bufferToBase64Url(ciphertextBuffer),
    iv: bufferToBase64Url(iv),
    keyFragment: bufferToBase64Url(rawKeyBuffer)
  };
}

/**
 * Decrypt ciphertext using key read from window.location.hash and passed IV.
 * Immediately scrubs the hash from browser history to prevent key leakage.
 * 
 * @param {string} encryptedDataB64Url
 * @param {string} ivB64Url
 * @returns {Promise<string>} Plaintext secret
 */
export async function decryptSecret(encryptedDataB64Url, ivB64Url) {
  // 1. Read key from window.location.hash.slice(1)
  const keyFragment = window.location.hash.slice(1);

  if (!keyFragment) {
    throw new Error('Missing decryption key in URL.');
  }

  // 2. Immediately scrub the hash from the address bar so it does not linger in browser history
  window.history.replaceState(null, '', window.location.pathname + window.location.search);

  // 3. Import raw key with extractable: false for security
  const rawKeyBuffer = base64UrlToBuffer(keyFragment);
  const cryptoObj = typeof window !== 'undefined' ? window.crypto : globalThis.crypto;

  const key = await cryptoObj.subtle.importKey(
    'raw',
    rawKeyBuffer,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );

  // 4. Decode IV and Ciphertext
  const ivBuffer = base64UrlToBuffer(ivB64Url);
  const ciphertextBuffer = base64UrlToBuffer(encryptedDataB64Url);

  // 5. Decrypt via AES-GCM
  const decryptedBuffer = await cryptoObj.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(ivBuffer)
    },
    key,
    ciphertextBuffer
  );

  // 6. Decode decrypted UTF-8 bytes to string
  const decoder = new TextDecoder();
  return decoder.decode(decryptedBuffer);
}
