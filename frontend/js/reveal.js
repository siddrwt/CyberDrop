import { decryptPayload } from './crypto.js';

const loadingState = document.getElementById('loading-state');
const preRevealState = document.getElementById('pre-reveal-state');
const revealBtn = document.getElementById('reveal-btn');
const pinSection = document.getElementById('pin-section');
const unlockPin = document.getElementById('unlock-pin');
const pinErrorMsg = document.getElementById('pin-error-msg');

const revealedState = document.getElementById('revealed-state');
const textResultWrapper = document.getElementById('text-result-wrapper');
const secretOutput = document.getElementById('secret-output');
const copySecretBtn = document.getElementById('copy-secret-btn');

const fileResultWrapper = document.getElementById('file-result-wrapper');
const revealedFileName = document.getElementById('revealed-file-name');
const revealedFileMeta = document.getElementById('revealed-file-meta');
const revealedFileNoteBox = document.getElementById('revealed-file-note-box');
const revealedFileNote = document.getElementById('revealed-file-note');
const downloadFileBtn = document.getElementById('download-file-btn');

const errorCard = document.getElementById('error-card');
const errorMessage = document.getElementById('error-message');

let decryptedFileBlobUrl = null;
let decryptedDownloadName = 'secret-file';

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// Extract secret ID from the last pathname segment: /s/:id
const pathSegments = window.location.pathname.split('/').filter(Boolean);
let secretId = pathSegments.pop();

// Fallback for query param (?id=...) if accessed via legacy path
if (!secretId || secretId === 'secret.html' || secretId === 'secret') {
  const urlParams = new URLSearchParams(window.location.search);
  secretId = urlParams.get('id');
}

// Check upfront if decryption key fragment is present in hash
const hasKey = Boolean(window.location.hash && window.location.hash.length > 1);

function showError(msg) {
  if (loadingState) loadingState.classList.add('hidden');
  if (preRevealState) preRevealState.classList.add('hidden');
  if (revealedState) revealedState.classList.add('hidden');
  if (errorCard) {
    errorCard.classList.remove('hidden');
    errorMessage.textContent = msg;
  }
}

// Initialize page with non-destructive status check
let requiresPin = false;

async function checkStatus() {
  if (!secretId) {
    showError('Invalid URL: No secret identifier provided.');
    return;
  }
  if (!hasKey) {
    showError('Missing decryption key in URL. Without the key in the link hash, this secret cannot be unlocked.');
    return;
  }

  try {
    // Non-destructive metadata query (does NOT burn the secret)
    const response = await fetch(`/api/secrets/${secretId}/status`);

    if (response.status === 404) {
      showError('Secret not found, expired, or already burned.');
      return;
    }

    if (!response.ok) {
      throw new Error('Failed to verify secret status.');
    }

    const data = await response.json();

    if (!data.exists) {
      showError('Secret not found, expired, or already burned.');
      return;
    }

    // Ready to display pre-reveal view
    requiresPin = Boolean(data.requiresPin);
    loadingState.classList.add('hidden');
    preRevealState.classList.remove('hidden');

    if (requiresPin) {
      pinSection.classList.remove('hidden');
      unlockPin.focus();
    }
  } catch (err) {
    console.error('Status check error:', err);
    showError('Unable to connect to vault or secret has already been purged.');
  }
}

checkStatus();

// Unlock and reveal secret
revealBtn.addEventListener('click', async () => {
  // Clear any existing PIN error
  pinErrorMsg.classList.add('hidden');
  pinErrorMsg.textContent = '';

  const pinVal = unlockPin.value.trim();

  if (requiresPin && (!pinVal || !/^\d{4,6}$/.test(pinVal))) {
    pinErrorMsg.textContent = 'Please enter a valid 4–6 digit PIN.';
    pinErrorMsg.classList.remove('hidden');
    unlockPin.focus();
    return;
  }

  revealBtn.disabled = true;
  revealBtn.innerHTML = '<span class="spinner"></span> Verifying & decrypting...';

  try {
    const payload = {};
    if (requiresPin) {
      payload.pin = pinVal;
    }

    // 1. Request encrypted blob from the backend
    const response = await fetch(`/api/secrets/${secretId}/unlock`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });

    // 2. Handle invalid PIN (401) without scrubbing hash or destroying document
    if (response.status === 401) {
      revealBtn.disabled = false;
      revealBtn.innerHTML = 'Reveal &amp; Burn Secret';
      pinErrorMsg.textContent = 'Incorrect PIN — try again';
      pinErrorMsg.classList.remove('hidden');
      unlockPin.select();
      unlockPin.focus();
      return;
    }

    // 3. Handle not found / burned / expired (404)
    if (!response.ok) {
      let serverErrorMsg = 'Secret not found, already burned, or expired.';
      try {
        const errorData = await response.json();
        if (errorData.error) serverErrorMsg = errorData.error;
      } catch (_) {}
      throw new Error(serverErrorMsg);
    }

    const data = await response.json();

    if (!data.encryptedData || !data.iv) {
      throw new Error('Corrupted secret payload received from vault.');
    }

    // 4. Decrypt locally in browser using Web Crypto API and scrub hash from address bar
    const result = await decryptPayload(data.encryptedData, data.iv);

    // 5. Present decrypted secret (text or file)
    preRevealState.classList.add('hidden');
    revealedState.classList.remove('hidden');

    if (result.kind === 'file') {
      textResultWrapper.classList.add('hidden');
      fileResultWrapper.classList.remove('hidden');

      // Sanitize filename display & download attribute
      const safeName = String(result.name || 'secret-file').replace(/[\\/:*?"<>|\x00-\x1f]/g, '_');
      decryptedDownloadName = safeName;

      revealedFileName.textContent = safeName;
      revealedFileMeta.textContent = `${formatBytes(result.size)} • ${result.type}`;

      if (result.note) {
        revealedFileNote.textContent = result.note;
        revealedFileNoteBox.classList.remove('hidden');
      } else {
        revealedFileNoteBox.classList.add('hidden');
      }

      if (decryptedFileBlobUrl) {
        URL.revokeObjectURL(decryptedFileBlobUrl);
      }
      const blob = new Blob([result.bytes], { type: result.type || 'application/octet-stream' });
      decryptedFileBlobUrl = URL.createObjectURL(blob);
    } else {
      fileResultWrapper.classList.add('hidden');
      textResultWrapper.classList.remove('hidden');
      secretOutput.textContent = result.text;
    }
  } catch (error) {
    console.error('Failed to reveal secret:', error);
    showError(error.message || 'Decryption failed or the secret has been permanently deleted.');
  }
});

downloadFileBtn.addEventListener('click', () => {
  if (!decryptedFileBlobUrl) return;
  const link = document.createElement('a');
  link.href = decryptedFileBlobUrl;
  link.download = decryptedDownloadName;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);

  const originalText = downloadFileBtn.textContent;
  downloadFileBtn.textContent = 'Downloaded!';
  downloadFileBtn.classList.add('btn-success');
  setTimeout(() => {
    downloadFileBtn.textContent = originalText;
    downloadFileBtn.classList.remove('btn-success');
  }, 2000);
});

window.addEventListener('beforeunload', () => {
  if (decryptedFileBlobUrl) {
    URL.revokeObjectURL(decryptedFileBlobUrl);
  }
});

copySecretBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(secretOutput.textContent);
    const originalText = copySecretBtn.textContent;
    copySecretBtn.textContent = 'Copied!';
    copySecretBtn.classList.add('btn-success');
    setTimeout(() => {
      copySecretBtn.textContent = originalText;
      copySecretBtn.classList.remove('btn-success');
    }, 2000);
  } catch (err) {
    alert('Failed to copy to clipboard.');
  }
});
