import rateLimit from 'express-rate-limit';

/**
 * Rate limiter for unlock attempts to prevent 4–6 digit PIN brute-forcing.
 * Max 5 requests per 15 minutes per IP.
 */
export const unlockLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // Limit each IP to 5 unlock requests per windowMs
  standardHeaders: true, // Return standard RateLimit-* headers
  legacyHeaders: false, // Disable X-RateLimit-* headers
  statusCode: 429,
  message: {
    error: 'Too many unlock attempts. Please try again later.'
  }
});

/**
 * Rate limiter for secret creation to prevent database storage flooding.
 * Max 30 requests per 15 minutes per IP.
 */
export const createLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 30, // Limit each IP to 30 creation requests per windowMs
  standardHeaders: true,
  legacyHeaders: false,
  statusCode: 429,
  message: {
    error: 'Too many secrets created. Please try again later.'
  }
});
