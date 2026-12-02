/**
 * Input sanitization & validation middleware for CipherDrop
 */

/**
 * Recursively strip object keys starting with '$' or containing '.'
 * to prevent NoSQL operator injection while avoiding Express 5 req.query mutation issues.
 */
function sanitizeObject(obj) {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      if (typeof obj[i] === 'object' && obj[i] !== null) {
        sanitizeObject(obj[i]);
      }
    }
    return obj;
  }
  for (const key of Object.keys(obj)) {
    if (key.startsWith('$') || key.includes('.')) {
      delete obj[key];
    } else if (typeof obj[key] === 'object' && obj[key] !== null) {
      sanitizeObject(obj[key]);
    }
  }
  return obj;
}

/**
 * Middleware: Sanitize req.body against NoSQL injection
 */
export function sanitizeBody(req, res, next) {
  if (req.body && typeof req.body === 'object') {
    sanitizeObject(req.body);
  }
  next();
}

/**
 * Middleware: Validate :id route parameters against /^[a-f0-9]{32}$/i or standard 24-hex ObjectId
 * Returns 400 on malformed IDs before querying MongoDB.
 */
export function validateId(req, res, next) {
  const { id } = req.params;
  if (!id || (!/^[a-f0-9]{32}$/i.test(id) && !/^[a-f0-9]{24}$/i.test(id))) {
    return res.status(400).json({ error: 'Invalid secret identifier.' });
  }
  next();
}

/**
 * Middleware: Validate POST /api/secrets payload
 * - encryptedData and iv must be non-empty Base64URL strings (/^[A-Za-z0-9_-]+$/)
 * - ttlSeconds must be an integer between 60 and 604800 (7 days)
 * - pin (if provided) must match /^\d{4,6}$/
 */
export function validateCreateSecret(req, res, next) {
  const { encryptedData, iv, ttlSeconds, pin } = req.body || {};

  const B64URL_REGEX = /^[A-Za-z0-9_-]+$/;
  const MAX_ENCRYPTED_CHARS = 8 * 1024 * 1024; // ~5 MB binary file after Base64URL encoding

  if (
    !encryptedData ||
    typeof encryptedData !== 'string' ||
    encryptedData.length > MAX_ENCRYPTED_CHARS ||
    !B64URL_REGEX.test(encryptedData)
  ) {
    return res.status(400).json({
      error: 'Invalid or oversized encryptedData: must be a Base64URL string within 5 MB file limit.'
    });
  }

  if (!iv || typeof iv !== 'string' || !B64URL_REGEX.test(iv)) {
    return res.status(400).json({
      error: 'Invalid or missing iv: must be a non-empty Base64URL string.'
    });
  }

  if (ttlSeconds !== undefined && ttlSeconds !== null) {
    const ttlNum = Number(ttlSeconds);
    if (!Number.isInteger(ttlNum) || ttlNum < 60 || ttlNum > 604800) {
      return res.status(400).json({
        error: 'Invalid ttlSeconds: must be an integer between 60 and 604800 (7 days).'
      });
    }
  }

  if (pin !== undefined && pin !== null && String(pin).trim() !== '') {
    const pinStr = String(pin).trim();
    if (!/^\d{4,6}$/.test(pinStr)) {
      return res.status(400).json({
        error: 'Invalid PIN: PIN must be between 4 and 6 digits.'
      });
    }
  }

  next();
}
