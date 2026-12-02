# 🔒 CipherDrop — Zero-Knowledge Ephemeral Secret-Sharing Vault

[![Node.js](https://img.shields.io/badge/Node.js-v20%2B-green.svg)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-4.21-blue.svg)](https://expressjs.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Mongoose-brightgreen.svg)](https://www.mongodb.com/)
[![Cryptography](https://img.shields.io/badge/Web%20Crypto%20API-AES--256--GCM-red.svg)](#cryptographic-architecture)
[![License](https://img.shields.io/badge/License-ISC-yellow.svg)](LICENSE)

**CipherDrop** is a production-grade, zero-knowledge ephemeral vault engineered for sharing highly confidential credentials, API keys, private certificates, and passwords. 

The server **never** has access to plaintext secrets or decryption keys. Cryptographic operations take place entirely client-side inside the user's browser using the native **Web Crypto API (AES-256-GCM)**. Once accessed or expired, secrets are atomically and irreversibly wiped from the database.

---

## 🛡️ Core Security Architecture

```
                       SENDER BROWSER
                             │
     1. Encrypts plaintext locally via AES-256-GCM
     2. Generates random 256-bit key & 12-byte IV
     3. Key is appended ONLY to URL hash (#keyFragment)
                             │
            POST /api/secrets (Ciphertext + IV + optional PIN)
            [URL hash fragment is NEVER transmitted over HTTP]
                             ▼
                    EXPRESS & MONGODB ATLAS
                             │
     4. Stores encryptedData, iv, TTL index, & bcrypt(PIN)
     5. Exposes non-destructive status check (/status)
     6. Enforces IP rate limiting & NoSQL sanitization
                             │
            POST /api/secrets/:id/unlock (Atomic delete on claim)
                             ▼
                      RECEIVER BROWSER
                             │
     7. Safe Status Check: Checks if alive without burning
     8. User inputs PIN (if required) & clicks "Reveal & Burn"
     9. Atomic unlock: Server verifies bcrypt PIN and deletes doc
    10. Client decrypts ciphertext using #keyFragment
    11. Address bar hash is immediately wiped (history scrub)
```

### 1. Zero-Knowledge Cryptography (AES-256-GCM)
- Keys are generated in the sender's browser (`window.crypto.subtle.generateKey`) as 256-bit AES-GCM keys with a cryptographically secure 12-byte (96-bit) initialization vector (IV).
- The exported raw key is encoded to a URL-safe Base64URL string and appended **exclusively** to the URL hash fragment:
  ```text
  https://vault.example.com/s/<secretId>#<base64UrlKey>
  ```
  Per RFC 3986, URI fragment identifiers (`#...`) are processed purely on the client and are **never transmitted to the server** in HTTP request headers.

### 2. URL History Scrubbing
Upon clicking **"Reveal & Burn Secret"**, the client-side JavaScript reads the key fragment and immediately invokes:
```javascript
window.history.replaceState(null, "", window.location.pathname + window.location.search);
```
This instantly removes the encryption key from the browser's address bar and navigation history, mitigating shoulder-surfing and history snooping.

### 3. Web Crawler & Link-Preview Shield
Messaging clients (Slack, Discord, Microsoft Teams, WhatsApp, Telegram, iMessage) send automated scraper bots to generate link previews for URLs. 
- Traditional pastebins burn the secret on the first incoming `GET` request, causing bot crawlers to destroy user secrets before the recipient ever opens them.
- CipherDrop introduces a **two-stage verification**:
  1. `GET /api/secrets/:id/status` is a **non-destructive metadata check** that reports existence and PIN requirement without touching the secret.
  2. The actual destruction and payload delivery occurs **only** via an explicit user click sending `POST /api/secrets/:id/unlock`.

### 4. Optional 4–6 Digit PIN Protection
- Senders can layer an optional 4–6 digit PIN for defense-in-depth.
- The server hashes valid PINs using **`bcrypt`** (salt cost 10) before persisting.
- Failed PIN attempts return `401 Unauthorized` without deleting the document, allowing genuine recipients to retry.
- An aggressive rate-limiter prevents brute-force enumeration.

### 5. Atomic TOCTOU (Time-of-Check to Time-of-Use) Defense
In `POST /api/secrets/:id/unlock`, concurrent race conditions are eliminated using MongoDB's atomic document operations:
```javascript
const burnedSecret = await Secret.findOneAndDelete({ _id: secret._id });
if (!burnedSecret) {
  return res.status(404).json({ error: "Secret not found, expired, or already burned." });
}
```
If two requests arrive simultaneously, exactly one will receive the document; the other will receive `null` and fail with `404`.

---

## 🔒 Application Security (AppSec) Hardening

| Security Layer | Implementation | Purpose |
| :--- | :--- | :--- |
| **Content Security Policy** | `helmet` CSP (`default-src 'self'`, `script-src 'self'`, etc.) | Blocks cross-site scripting (XSS) and prevents rogue scripts from exfiltrating `window.location.hash`. |
| **Header Hardening** | `helmet`, `app.disable('x-powered-by')` | Disables framework fingerprinting and clickjacking (`frame-ancestors 'none'`). |
| **Brute-Force Rate Limiting** | `express-rate-limit` on unlock endpoint | Restricts unlock requests to **5 attempts per 15 minutes** per IP. |
| **Storage Flooding Defense** | `express-rate-limit` on creation endpoint | Restricts secret creation to **30 requests per 15 minutes** per IP. |
| **NoSQL Operator Injection Defense** | Custom recursive sanitizer (`middleware/validate.js`) | Recursively strips object keys beginning with `$` or containing `.` from `req.body`. |
| **Strict Route Validation** | Regex parameter validator (`/^[a-f0-9]{24,32}$/i`) | Blocks SQL/NoSQL injection payloads and directory traversal before database lookup. |
| **Payload Sanitization** | Regex check (`/^[A-Za-z0-9_-]+$/`) | Enforces clean Base64URL encoding for `encryptedData` and `iv`. |
| **Payload Size Capping** | `express.json({ limit: '100kb' })` | Prevents memory exhaustion attacks via oversized JSON bodies. |
| **Safe Error Handling** | Global Express error handler | Prevents stack trace leakage on unhandled exceptions and catches malformed JSON. |

---

## 📁 Project Directory Structure

```text
cipherdrop/
├── .env                      # Environment configuration (ignored in git)
├── .env.example              # Clean configuration template for deployments
├── .gitignore                # Git exclusion rules
├── package.json              # Node.js dependencies and scripts (ES Modules)
├── backend/
│   ├── server.js             # Express entry point, middleware & CSP configuration
│   ├── config/
│   │   └── db.js             # Mongoose connection handler for MongoDB Atlas
│   ├── models/
│   │   └── Secret.js         # Mongoose schema with TTL index and bcrypt pinHash
│   ├── routes/
│   │   └── secrets.js        # REST API endpoints (create, status, unlock)
│   └── middleware/
│       ├── rateLimiters.js   # express-rate-limit rules (unlock & creation limiters)
│       └── validate.js       # NoSQL sanitizer, ID validator & payload validation
└── frontend/
    ├── index.html            # Sender UI (Zero inline scripts or styles)
    ├── secret.html           # Receiver UI (Crawler-safe, dynamic PIN prompt)
    ├── css/
    │   └── style.css         # Cybersecurity dark theme (Obsidian & Emerald palette)
    └── js/
        ├── crypto.js         # Web Crypto API AES-256-GCM & Base64URL helpers
        ├── create.js         # Sender DOM binding & client-side encryption flow
        └── reveal.js         # Receiver status check, PIN prompt & decryption flow
```

---

## 🔌 API Reference

### 1. Create a Secret
- **Endpoint:** `POST /api/secrets`
- **Rate Limit:** 30 requests / 15 minutes per IP
- **Request Body:**
  ```json
  {
    "encryptedData": "b64url_string",
    "iv": "b64url_string",
    "ttlSeconds": 86400,
    "pin": "1234" // Optional, 4–6 digits
  }
  ```
- **Response (201 Created):**
  ```json
  {
    "id": "67406a4b1f486a0b94c03b12",
    "expiresAt": "2026-11-23T22:38:00.000Z",
    "burnAfterRead": true,
    "requiresPin": true
  }
  ```

### 2. Check Secret Status (Non-Destructive)
- **Endpoint:** `GET /api/secrets/:id/status`
- **Description:** Checks if the secret exists and whether a PIN is required. **Does not destroy the secret.**
- **Response (200 OK):**
  ```json
  {
    "exists": true,
    "requiresPin": true
  }
  ```
- **Response (404 Not Found):**
  ```json
  {
    "exists": false,
    "error": "Secret not found, expired, or already burned."
  }
  ```

### 3. Unlock & Burn Secret
- **Endpoint:** `POST /api/secrets/:id/unlock`
- **Rate Limit:** 5 requests / 15 minutes per IP
- **Request Body:**
  ```json
  {
    "pin": "1234" // Optional if secret has no PIN
  }
  ```
- **Response (200 OK):** (Secret is permanently deleted from MongoDB)
  ```json
  {
    "encryptedData": "b64url_string",
    "iv": "b64url_string"
  }
  ```
- **Response (401 Unauthorized):**
  ```json
  {
    "error": "Invalid PIN. Secret remains locked."
  }
  ```

---

## 🚀 Getting Started

### Prerequisites
- [Node.js](https://nodejs.org/) v18.0.0 or higher
- A running [MongoDB Atlas](https://www.mongodb.com/atlas) cluster (or local MongoDB server)

### 1. Clone & Install
```bash
git clone https://github.com/<your-username>/cipherdrop.git
cd cipherdrop
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Edit `.env` with your MongoDB connection string and desired port:
```env
PORT=3000
MONGO_URI=mongodb+srv://<username>:<password>@<cluster>.mongodb.net/cipherdrop?retryWrites=true&w=majority
```

> **MongoDB Atlas Configuration Tip:**
> 1. Ensure your database user has `readWrite` permissions on the `cipherdrop` database.
> 2. Under **Network Access**, whitelist your IP address (or `0.0.0.0/0` for cloud deployment).
> 3. If your database password contains special characters (`@`, `:`, `/`), URL-encode them.

### 3. Run the Server
```bash
# Production mode
npm start

# Development mode (with auto-reload)
npm run dev
```

Visit **`http://localhost:3000`** in your browser.

---

## 🧪 Security & Verification Testing

CipherDrop includes built-in safeguards verifiable via standard HTTP clients:

1. **Verify Strict CSP:**
   ```bash
   curl -I http://localhost:3000/
   # Observe Content-Security-Policy header with default-src 'self' and frame-ancestors 'none'
   # Observe absence of X-Powered-By
   ```

2. **Verify Malformed ID Protection:**
   ```bash
   curl http://localhost:3000/api/secrets/invalid-id/status
   # HTTP 400 Bad Request: {"error":"Invalid secret identifier."}
   ```

3. **Verify NoSQL Injection Sanitization:**
   ```bash
   curl -X POST http://localhost:3000/api/secrets \
     -H "Content-Type: application/json" \
     -d '{"encryptedData":"test","iv":"test","pin":{"$ne":""}}'
   # Sanitizer strips "$ne", preventing operator injection
   ```

---

## 📄 License
This project is open-source and available under the [ISC License](LICENSE).
