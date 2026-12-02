import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcrypt';
import Secret from '../models/Secret.js';
import { unlockLimiter, createLimiter } from '../middleware/rateLimiters.js';
import { validateId, validateCreateSecret } from '../middleware/validate.js';

const router = express.Router();

/**
 * POST /api/secrets
 * Store an encrypted secret blob.
 * Protected with createLimiter and validateCreateSecret.
 */
router.post('/', createLimiter, validateCreateSecret, async (req, res, next) => {
  try {
    const { encryptedData, iv, ttlSeconds = 86400, burnAfterRead = true, maxViews = 1, pin } = req.body;

    // Optional PIN bcrypt hashing
    let pinHash = null;
    if (pin !== undefined && pin !== null && String(pin).trim() !== '') {
      const pinStr = String(pin).trim();
      pinHash = await bcrypt.hash(pinStr, 10);
    }

    const validTTL = Number(ttlSeconds) || 86400;
    const expiresAt = new Date(Date.now() + validTTL * 1000);

    const secret = new Secret({
      encryptedData,
      iv,
      pinHash,
      expiresAt,
      burnAfterRead: Boolean(burnAfterRead),
      maxViews: burnAfterRead ? 1 : Math.max(1, Number(maxViews) || 1)
    });

    await secret.save();

    return res.status(201).json({
      id: secret._id,
      expiresAt: secret.expiresAt,
      burnAfterRead: secret.burnAfterRead,
      requiresPin: Boolean(pinHash)
    });
  } catch (error) {
    next(error);
  }
});

/**
 * GET /api/secrets/:id/status
 * Non-destructive status and metadata check.
 */
router.get('/:id/status', validateId, async (req, res, next) => {
  try {
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({
        exists: false,
        error: 'Secret not found, expired, or already burned.'
      });
    }

    const secret = await Secret.findOne({ _id: id });

    if (!secret || secret.expiresAt <= new Date()) {
      if (secret) {
        await Secret.findOneAndDelete({ _id: id });
      }
      return res.status(404).json({
        exists: false,
        error: 'Secret not found, expired, or already burned.'
      });
    }

    return res.status(200).json({
      exists: true,
      requiresPin: Boolean(secret.pinHash)
    });
  } catch (error) {
    next(error);
  }
});

/**
 * POST /api/secrets/:id/unlock
 * Rate-limited unlock endpoint with TOCTOU race condition defense.
 */
router.post('/:id/unlock', unlockLimiter, validateId, async (req, res, next) => {
  try {
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ error: 'Secret not found, already burned, or expired.' });
    }

    // 1. Query document non-destructively
    const secret = await Secret.findOne({ _id: id });

    if (!secret || secret.expiresAt <= new Date()) {
      if (secret) {
        await Secret.findOneAndDelete({ _id: id });
      }
      return res.status(404).json({ error: 'Secret not found, already burned, or expired.' });
    }

    // 2. PIN verification if secret is PIN-protected
    if (secret.pinHash) {
      const userPin = String(req.body?.pin || '').trim();
      const isMatch = await bcrypt.compare(userPin, secret.pinHash);

      if (!isMatch) {
        // Return 401 WITHOUT deleting the document so the recipient can re-enter PIN
        return res.status(401).json({ error: 'Invalid PIN. Secret remains locked.' });
      }
    }

    // 3. Close the TOCTOU Window: Atomically delete and check return value
    const burnedSecret = await Secret.findOneAndDelete({ _id: secret._id });
    if (!burnedSecret) {
      return res.status(404).json({ error: 'Secret not found, expired, or already burned.' });
    }

    return res.status(200).json({
      encryptedData: burnedSecret.encryptedData,
      iv: burnedSecret.iv
    });
  } catch (error) {
    next(error);
  }
});

/**
 * GET /api/secrets/:id
 * Direct API retrieval endpoint (backwards compatibility)
 */
router.get('/:id', validateId, async (req, res, next) => {
  try {
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(404).json({ error: 'Secret not found, already burned, or expired.' });
    }

    const secret = await Secret.findOne({ _id: id });

    if (!secret || secret.expiresAt <= new Date()) {
      if (secret) {
        await Secret.findOneAndDelete({ _id: id });
      }
      return res.status(404).json({ error: 'Secret not found, already burned, or expired.' });
    }

    if (secret.pinHash) {
      return res.status(401).json({ error: 'This secret requires PIN verification. Use POST /api/secrets/:id/unlock.' });
    }

    const burnedSecret = await Secret.findOneAndDelete({ _id: id });
    if (!burnedSecret) {
      return res.status(404).json({ error: 'Secret not found, expired, or already burned.' });
    }

    return res.status(200).json({
      encryptedData: burnedSecret.encryptedData,
      iv: burnedSecret.iv
    });
  } catch (error) {
    next(error);
  }
});

export default router;
