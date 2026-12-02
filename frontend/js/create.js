import { encryptSecret } from './crypto.js';

const secretForm = document.getElementById('secret-form');
const secretInput = document.getElementById('secret-input');
const ttlSelect = document.getElementById('ttl-select');
const secretPin = document.getElementById('secret-pin');
const submitBtn = document.getElementById('submit-btn');

const formCard = document.getElementById('form-card');
const resultCard = document.getElementById('result-card');
const pinNoticeCard = document.getElementById('pin-notice-card');
const secretUrlInput = document.getElementById('secret-url');
const copyBtn = document.getElementById('copy-btn');
const resetBtn = document.getElementById('reset-btn');
const statusMessage = document.getElementById('status-message');

secretForm.addEventListener('submit', async (e) => {
  e.preventDefault();

  const plaintext = secretInput.value.trim();
  if (!plaintext) {
    statusMessage.textContent = 'Please enter a message to encrypt.';
    statusMessage.className = 'status-msg error';
    return;
  }

  // Client-side PIN validation
  const pinValue = secretPin.value.trim();
  if (pinValue && !/^\d{4,6}$/.test(pinValue)) {
    statusMessage.textContent = 'PIN must be between 4 and 6 numeric digits.';
    statusMessage.className = 'status-msg error';
    secretPin.focus();
    return;
  }

  submitBtn.disabled = true;
  submitBtn.innerHTML = '<span class="spinner"></span> Encrypting locally...';
  statusMessage.textContent = '';
  statusMessage.className = 'status-msg';

  try {
    // 1. Client-side Zero-Knowledge AES-256-GCM encryption
    const { encryptedData, iv, keyFragment } = await encryptSecret(plaintext);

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
    statusMessage.textContent = error.message || 'Failed to encrypt and store secret.';
    statusMessage.className = 'status-msg error';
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
  submitBtn.disabled = false;
  submitBtn.innerHTML = 'Encrypt &amp; Generate Link';
  statusMessage.textContent = '';
  statusMessage.className = 'status-msg';
  resultCard.classList.add('hidden');
  formCard.classList.remove('hidden');
  secretInput.focus();
});
