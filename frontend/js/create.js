import { encryptSecret, encryptFileSecret, MAX_FILE_SIZE_BYTES } from './crypto.js';

const secretForm = document.getElementById('secret-form');
const secretInput = document.getElementById('secret-input');
const ttlSelect = document.getElementById('ttl-select');
const secretPin = document.getElementById('secret-pin');
const submitBtn = document.getElementById('submit-btn');

// Mode switcher & file upload elements
const modeTextBtn = document.getElementById('mode-text-btn');
const modeFileBtn = document.getElementById('mode-file-btn');
const textModePanel = document.getElementById('text-mode-panel');
const fileModePanel = document.getElementById('file-mode-panel');
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');
const filePreview = document.getElementById('file-preview');
const fileNameEl = document.getElementById('file-name');
const fileSizeEl = document.getElementById('file-size');
const clearFileBtn = document.getElementById('clear-file-btn');
const fileNoteInput = document.getElementById('file-note');

const formCard = document.getElementById('form-card');
const resultCard = document.getElementById('result-card');
const pinNoticeCard = document.getElementById('pin-notice-card');
const secretUrlInput = document.getElementById('secret-url');
const copyBtn = document.getElementById('copy-btn');
const resetBtn = document.getElementById('reset-btn');
const statusMessage = document.getElementById('status-message');

let activeMode = 'text'; // 'text' | 'file'
let selectedFile = null;

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function clearStatusError() {
  statusMessage.textContent = '';
  statusMessage.className = 'status-msg';
}

function setStatusError(msg) {
  statusMessage.textContent = msg;
  statusMessage.className = 'status-msg error';
}

function switchMode(mode) {
  activeMode = mode;
  clearStatusError();

  if (mode === 'text') {
    modeTextBtn.classList.add('active');
    modeTextBtn.setAttribute('aria-selected', 'true');
    modeFileBtn.classList.remove('active');
    modeFileBtn.setAttribute('aria-selected', 'false');
    textModePanel.classList.remove('hidden');
    fileModePanel.classList.add('hidden');
    secretInput.focus();
  } else {
    modeFileBtn.classList.add('active');
    modeFileBtn.setAttribute('aria-selected', 'true');
    modeTextBtn.classList.remove('active');
    modeTextBtn.setAttribute('aria-selected', 'false');
    fileModePanel.classList.remove('hidden');
    textModePanel.classList.add('hidden');
  }
}

function handleSelectedFile(file) {
  clearStatusError();
  if (!file) return;

  if (file.size > MAX_FILE_SIZE_BYTES) {
    selectedFile = null;
    fileInput.value = '';
    filePreview.classList.add('hidden');
    dropZone.classList.remove('hidden');
    setStatusError(`File is too large (${formatBytes(file.size)}). Maximum allowed size is 5 MB.`);
    return;
  }

  selectedFile = file;
  fileNameEl.textContent = file.name;
  fileSizeEl.textContent = `${formatBytes(file.size)} • ${file.type || 'application/octet-stream'}`;
  dropZone.classList.add('hidden');
  filePreview.classList.remove('hidden');
}

function clearSelectedFile() {
  selectedFile = null;
  fileInput.value = '';
  filePreview.classList.add('hidden');
  dropZone.classList.remove('hidden');
  clearStatusError();
}

modeTextBtn.addEventListener('click', () => switchMode('text'));
modeFileBtn.addEventListener('click', () => switchMode('file'));

dropZone.addEventListener('click', () => fileInput.click());
dropZone.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    fileInput.click();
  }
});

fileInput.addEventListener('change', (e) => {
  if (e.target.files && e.target.files[0]) {
    handleSelectedFile(e.target.files[0]);
  }
});

dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  dropZone.classList.add('drag-active');
});

dropZone.addEventListener('dragleave', () => {
  dropZone.classList.remove('drag-active');
});

dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('drag-active');
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    handleSelectedFile(e.dataTransfer.files[0]);
  }
});

clearFileBtn.addEventListener('click', clearSelectedFile);

secretForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearStatusError();

  if (activeMode === 'text') {
    const plaintext = secretInput.value.trim();
    if (!plaintext) {
      setStatusError('Please enter a message to encrypt.');
      secretInput.focus();
      return;
    }
  } else {
    if (!selectedFile) {
      setStatusError('Please select or drop a file to encrypt.');
      return;
    }
    if (selectedFile.size > MAX_FILE_SIZE_BYTES) {
      setStatusError('Selected file exceeds the 5 MB limit.');
      return;
    }
  }

  // Client-side PIN validation
  const pinValue = secretPin.value.trim();
  if (pinValue && !/^\d{4,6}$/.test(pinValue)) {
    setStatusError('PIN must be between 4 and 6 numeric digits.');
    secretPin.focus();
    return;
  }

  submitBtn.disabled = true;
  submitBtn.innerHTML = '<span class="spinner"></span> Encrypting locally...';

  try {
    // 1. Client-side Zero-Knowledge AES-256-GCM encryption
    let encryptedPayload;
    if (activeMode === 'text') {
      encryptedPayload = await encryptSecret(secretInput.value.trim());
    } else {
      encryptedPayload = await encryptFileSecret(selectedFile, fileNoteInput.value.trim());
    }

    const { encryptedData, iv, keyFragment } = encryptedPayload;

    submitBtn.innerHTML = '<span class="spinner"></span> Storing encrypted vault...';

    // 2. Transmit ONLY ciphertext, IV, TTL, and optional PIN to backend
    const ttlSeconds = parseInt(ttlSelect.value, 10);
    const payload = {
      encryptedData,
      iv,
      ttlSeconds
    };

    if (pinValue) {
      payload.pin = pinValue;
    }

    const response = await fetch('/api/secrets', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });

    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.error || 'Server error occurred while storing secret.');
    }

    const data = await response.json();
    const secretId = data.id;

    // 3. Build full shareable URL with key sitting exclusively in the hash fragment
    const shareableUrl = `${window.location.origin}/s/${secretId}#${keyFragment}`;
    secretUrlInput.value = shareableUrl;

    // 4. Toggle PIN notice if configured
    if (pinValue && pinNoticeCard) {
      pinNoticeCard.classList.remove('hidden');
    } else if (pinNoticeCard) {
      pinNoticeCard.classList.add('hidden');
    }

    // 5. Switch view to result card
    formCard.classList.add('hidden');
    resultCard.classList.remove('hidden');
    secretUrlInput.select();
  } catch (error) {
    console.error('Encryption/Upload failed:', error);
    setStatusError(error.message || 'Failed to encrypt and store secret.');
    submitBtn.disabled = false;
    submitBtn.innerHTML = 'Encrypt &amp; Generate Link';
  }
});

// Copy link functionality
copyBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(secretUrlInput.value);
    const originalText = copyBtn.textContent;
    copyBtn.textContent = 'Copied!';
    copyBtn.classList.add('btn-success');
    setTimeout(() => {
      copyBtn.textContent = originalText;
      copyBtn.classList.remove('btn-success');
    }, 2000);
  } catch (err) {
    secretUrlInput.select();
    document.execCommand('copy');
    copyBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyBtn.textContent = 'Copy Link';
    }, 2000);
  }
});

// Reset and create another secret
resetBtn.addEventListener('click', () => {
  secretForm.reset();
  clearSelectedFile();
  switchMode('text');
  submitBtn.disabled = false;
  submitBtn.innerHTML = 'Encrypt &amp; Generate Link';
  clearStatusError();
  resultCard.classList.add('hidden');
  formCard.classList.remove('hidden');
  secretInput.focus();
});
