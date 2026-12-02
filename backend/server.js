import express from 'express';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import helmet from 'helmet';
import connectDB from './config/db.js';
import secretsRouter from './routes/secrets.js';
import { sanitizeBody } from './middleware/validate.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

dotenv.config({ path: path.resolve(__dirname, '../.env') });

const app = express();
const PORT = process.env.PORT || 3000;

// Connect to MongoDB
connectDB();

// Explicitly disable X-Powered-By header
app.disable('x-powered-by');

// Strict Content Security Policy (CSP) with Helmet
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        connectSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"]
      }
    }
  })
);

// Body Parser Middleware (8mb limit supports up to 5MB encrypted files encoded in Base64URL)
app.use(express.json({ limit: '8mb' }));
app.use(express.urlencoded({ extended: true, limit: '8mb' }));

// NoSQL Operator Injection Sanitization
app.use(sanitizeBody);

const frontendDir = path.resolve(__dirname, '../frontend');

// Serve static frontend assets
app.use(express.static(frontendDir));

// API Routes
app.use('/api/secrets', secretsRouter);

// Secret receiver page route (/s/:id)
app.get('/s/:id', (req, res) => {
  res.sendFile(path.join(frontendDir, 'secret.html'));
});

// Fallback receiver route (/secret)
app.get('/secret', (req, res) => {
  res.sendFile(path.join(frontendDir, 'secret.html'));
});

// Centralized Safe Error Handler
app.use((err, req, res, next) => {
  // Payload too large error handling
  if (err.type === 'entity.too.large' || err.status === 413) {
    return res.status(413).json({ error: 'Payload too large. Maximum file size is 5 MB.' });
  }

  // Malformed JSON parsing error handling
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({ error: 'Malformed JSON payload.' });
  }

  // Log error internally without leaking details to client
  console.error('[CipherDrop Error]:', err.message);

  return res.status(500).json({
    error: 'Internal server error.'
  });
});

app.listen(PORT, () => {
  console.log(`[CipherDrop Server] Running on http://localhost:${PORT}`);
});
