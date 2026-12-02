/**
 * CipherDrop Web Crypto API Utilities (AES-256-GCM)
 * Zero-Knowledge Client Cryptography Module (Text & Binary File Envelopes)
 */

const btoaFn = (str) => (typeof window !== 'undefined' ? window.btoa(str) : globalThis.btoa(str));
const atobFn = (str) => (typeof window !== 'undefined' ? window.atob(str) : globalThis.atob(str));

// 8-byte magic header identifying an encrypted file envelope ("CDFILE\x01\x00")
const FILE_MAGIC = new Uint8Array([0x43, 0x44, 0x46, 0x49, 0x4c, 0x45, 0x01, 0x00]);
export const MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Encode an ArrayBuffer or Uint8Array to a Base64URL string (no padding, url-safe chars).
 * Processes in 32KB chunks for fast handling of multi-megabyte files.
 * @param {ArrayBuffer|Uint8Array} buffer
 * @returns {string}
 */
export function bufferToBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  const CHUNK_SIZE = 0x8000; // 32KB
  const chunks = [];
  for (let i = 0; i < bytes.byteLength; i += CHUNK_SIZE) {
    const slice = bytes.subarray(i, i + CHUNK_SIZE);
    chunks.push(String.fromCharCode.apply(null, slice));
  }
  return btoaFn(chunks.join(''))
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
 * Encrypt arbitrary raw bytes using AES-256-GCM.
 * @param {Uint8Array|ArrayBuffer} rawBytes
 * @returns {Promise<{ encryptedData: string, iv: string, keyFragment: string }>}
 */
export async function encryptBytes(rawBytes) {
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

  // 3. Encrypt bytes with AES-GCM
  const ciphertextBuffer = await cryptoObj.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv
    },
    key,
    rawBytes
  );

  // 4. Export raw key bytes and format as Base64URL for hash fragment
  const rawKeyBuffer = await cryptoObj.subtle.exportKey('raw', key);

  return {
    encryptedData: bufferToBase64Url(ciphertextBuffer),
    iv: bufferToBase64Url(iv),
    keyFragment: bufferToBase64Url(rawKeyBuffer)
  };
}

/**
 * Encrypt plaintext secret in the browser using AES-256-GCM.
 * The server will never receive the plaintext or the generated key.
 *
 * @param {string} plaintext
 * @returns {Promise<{ encryptedData: string, iv: string, keyFragment: string }>}
 */
export async function encryptSecret(plaintext) {
  const encoder = new TextEncoder();
  const encodedData = encoder.encode(plaintext);
  return encryptBytes(encodedData);
}

/**
 * Package and encrypt a File (along with its metadata and optional note) client-side.
 * Format: [8-byte FILE_MAGIC][4-byte big-endian metaLen][UTF-8 JSON metadata][raw file bytes]
 *
 * @param {File} file
 * @param {string} note
 * @returns {Promise<{ encryptedData: string, iv: string, keyFragment: string }>}
 */
export async function encryptFileSecret(file, note = '') {
  if (!file) {
    throw new Error('No file selected.');
  }
  if (file.size > MAX_FILE_SIZE_BYTES) {
    throw new Error('File exceeds the 5 MB maximum limit.');
  }

  const encoder = new TextEncoder();
  const metadata = {
    name: file.name || 'secret-file',
    type: file.type || 'application/octet-stream',
    size: file.size,
    note: note || ''
  };
  const metaBytes = encoder.encode(JSON.stringify(metadata));
  const fileBuffer = await file.arrayBuffer();
  const fileBytes = new Uint8Array(fileBuffer);

  const envelope = new Uint8Array(FILE_MAGIC.length + 4 + metaBytes.length + fileBytes.length);
  envelope.set(FILE_MAGIC, 0);

  const view = new DataView(envelope.buffer);
  view.setUint32(FILE_MAGIC.length, metaBytes.length, false); // big-endian

  envelope.set(metaBytes, FILE_MAGIC.length + 4);
  envelope.set(fileBytes, FILE_MAGIC.length + 4 + metaBytes.length);

  return encryptBytes(envelope);
}

/**
 * Decrypt ciphertext bytes using key read from window.location.hash and passed IV.
 * Immediately scrubs the hash from browser history to prevent key leakage.
 *
 * @param {string} encryptedDataB64Url
 * @param {string} ivB64Url
 * @returns {Promise<Uint8Array>}
 */
export async function decryptToBytes(encryptedDataB64Url, ivB64Url) {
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

  return new Uint8Array(decryptedBuffer);
}

/**
 * Decrypt ciphertext to UTF-8 plaintext string (backwards-compatible helper).
 *
 * @param {string} encryptedDataB64Url
 * @param {string} ivB64Url
 * @returns {Promise<string>}
 */
export async function decryptSecret(encryptedDataB64Url, ivB64Url) {
  const bytes = await decryptToBytes(encryptedDataB64Url, ivB64Url);
  const decoder = new TextDecoder();
  return decoder.decode(bytes);
}

/**
 * Decrypt ciphertext and detect whether the payload is a plain text secret or an encrypted file envelope.
 *
 * @param {string} encryptedDataB64Url
 * @param {string} ivB64Url
 * @returns {Promise<{ kind: 'text', text: string } | { kind: 'file', name: string, type: string, size: number, note: string, bytes: Uint8Array }>}
 */
export async function decryptPayload(encryptedDataB64Url, ivB64Url) {
  const bytes = await decryptToBytes(encryptedDataB64Url, ivB64Url);

  // Check if buffer starts with 8-byte FILE_MAGIC
  let isFile = bytes.length >= FILE_MAGIC.length + 4;
  if (isFile) {
    for (let i = 0; i < FILE_MAGIC.length; i++) {
      if (bytes[i] !== FILE_MAGIC[i]) {
        isFile = false;
        break;
      }
    }
  }

  if (isFile) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const metaLen = view.getUint32(FILE_MAGIC.length, false);
    const metaStart = FILE_MAGIC.length + 4;
    const metaEnd = metaStart + metaLen;

    if (metaEnd <= bytes.length) {
      const decoder = new TextDecoder();
      const metaJson = decoder.decode(bytes.subarray(metaStart, metaEnd));
      const metadata = JSON.parse(metaJson);
      const fileBytes = bytes.subarray(metaEnd);

      return {
        kind: 'file',
        name: metadata.name || 'secret-file',
        type: metadata.type || 'application/octet-stream',
        size: typeof metadata.size === 'number' ? metadata.size : fileBytes.byteLength,
        note: metadata.note || '',
        bytes: fileBytes
      };
    }
  }

  const decoder = new TextDecoder();
  return {
    kind: 'text',
    text: decoder.decode(bytes)
  };
}
