/* ==========================================================================
   MediStore — Express + SQLite backend
   --------------------------------------------------------------------------
   Responsibilities:
     • Serve the static frontend from /public
     • Hash passwords with scrypt before storing them (never plaintext)
     • Issue opaque, HttpOnly session cookies; only SHA-256 token hashes are
       stored in SQLite
     • Protect the workspace page and private API endpoints
     • Provide sign-up, login, logout, session lookup, forgot-password and
       reset-password flows, with account lockout-style rate limiting

   Run:  npm install && npm start
   Node: >= 22.5 (uses the built-in node:sqlite module)
   ========================================================================== */
'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');
const cookieParser = require('cookie-parser');

/* --------------------------------------------------------------------------
   Configuration
   -------------------------------------------------------------------------- */
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PRODUCTION = NODE_ENV === 'production';
const PUBLIC_DIR = path.join(__dirname, 'public');
// The workspace page lives outside the static folder so no URL-normalisation
// trick can make express.static serve it without a valid session cookie.
const VIEWS_DIR = path.join(__dirname, 'views');
const DB_PATH = process.env.DATABASE_PATH || path.join(__dirname, 'data', 'medistore.sqlite');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

// Cookies are Secure by default in production. Set COOKIE_SECURE=false only
// when testing a production build over plain http://localhost.
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true' || (IS_PRODUCTION && process.env.COOKIE_SECURE !== 'false');
// Local development has no mail service wired up, so the forgot-password API
// returns a reset link the UI can show. Production never exposes reset links.
const EXPOSE_DEV_RESET_LINK = !IS_PRODUCTION && process.env.EXPOSE_DEV_RESET_LINK !== 'false';

const SESSION_COOKIE = 'medistore_session';
const SESSION_MS = 12 * 60 * 60 * 1000;          // 12 hours for session cookies
const REMEMBER_MS = 30 * 24 * 60 * 60 * 1000;    // 30 days for "Remember me"
const RESET_TOKEN_MS = 30 * 60 * 1000;           // reset links live for 30 minutes
const SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1, keylen: 64 });

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const scryptAsync = promisify(crypto.scrypt);

/* --------------------------------------------------------------------------
   Database
   -------------------------------------------------------------------------- */
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    remember INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    user_agent TEXT NOT NULL DEFAULT ''
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

  CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
  );
  CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets(user_id);
`);

/* --------------------------------------------------------------------------
   Small helpers
   -------------------------------------------------------------------------- */
function normalizeEmail(value) {
  return String(value == null ? '' : value).trim().toLowerCase();
}

function isValidEmail(email) {
  return email.length <= 254 && EMAIL_RE.test(email);
}

function normalizeName(value) {
  return String(value == null ? '' : value).trim().replace(/\s+/g, ' ');
}

function validatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) return 'Enter a password.';
  if (password.length < 8) return 'Password must be at least 8 characters long.';
  if (password.length > 128) return 'Password must be 128 characters or fewer.';
  if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
    return 'Password must include at least one letter and one number.';
  }
  return '';
}

function hashToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

function newToken() {
  return crypto.randomBytes(32).toString('base64url');
}

function getInitials(name, email) {
  const cleanName = normalizeName(name);
  if (cleanName) {
    const parts = cleanName.split(' ').filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    return cleanName.slice(0, 2).toUpperCase();
  }
  const local = String(email || '').split('@')[0].replace(/[^a-zA-Z0-9]+/g, ' ').trim();
  const parts = local.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  if (local) return local.slice(0, 2).toUpperCase();
  return 'MS';
}

function maskEmail(email) {
  const [local, domain] = String(email || '').split('@');
  if (!domain) return 'your email';
  const shown = local ? local[0] + '***' : '***';
  return `${shown}@${domain}`;
}

function toPublicUser(row) {
  return {
    id: row.id,
    email: row.email,
    name: row.name || '',
    initials: getInitials(row.name, row.email),
    createdAt: row.created_at,
    lastLoginAt: row.last_login_at || null
  };
}

// Only same-app destinations are ever accepted for post-login redirects.
function sanitizeNextPath(raw) {
  if (typeof raw !== 'string') return '/';
  const value = raw.trim();
  if (value === '/' || value === '/index.html' || value === 'index.html') return '/';
  if (/^\/index\.html(?:[?#][A-Za-z0-9_\-./?=&%#]*)?$/.test(value)) return value;
  return '/';
}

/* --------------------------------------------------------------------------
   Password hashing (scrypt, salted, constant-time verification)
   -------------------------------------------------------------------------- */
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(password, salt, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p
  });
  return `scrypt$${SCRYPT_PARAMS.N}$${SCRYPT_PARAMS.r}$${SCRYPT_PARAMS.p}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash || '').split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
    const salt = Buffer.from(parts[4], 'base64url');
    const expected = Buffer.from(parts[5], 'base64url');
    if (!salt.length || !expected.length) return false;
    const derived = await scryptAsync(password, salt, expected.length, { N, r, p });
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch (err) {
    return false;
  }
}

// A dummy hash keeps failed logins for unknown emails roughly as slow as real ones.
let dummyPasswordHash = '';

/* --------------------------------------------------------------------------
   Sessions
   -------------------------------------------------------------------------- */
function parseSessionFromRequest(req) {
  const raw = req.cookies ? req.cookies[SESSION_COOKIE] : null;
  if (typeof raw !== 'string' || raw.length < 20 || raw.length > 200) return null;

  const row = db.prepare(`
    SELECT
      s.id AS session_id,
      s.expires_at AS session_expires_at,
      s.remember AS session_remember,
      u.id AS id,
      u.email AS email,
      u.name AS name,
      u.created_at AS created_at,
      u.last_login_at AS last_login_at
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(hashToken(raw));

  if (!row) return null;
  if (row.session_expires_at <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.session_id);
    return null;
  }

  return {
    sessionId: row.session_id,
    expiresAt: row.session_expires_at,
    remember: Boolean(row.session_remember),
    tokenHash: hashToken(raw),
    user: {
      id: row.id,
      email: row.email,
      name: row.name,
      created_at: row.created_at,
      last_login_at: row.last_login_at
    }
  };
}

function sessionCookieOptions(remember) {
  const options = {
    httpOnly: true,
    sameSite: 'lax',
    secure: COOKIE_SECURE,
    path: '/'
  };
  if (remember) options.maxAge = REMEMBER_MS;
  return options;
}

function createSession(req, res, userId, remember) {
  const rawToken = newToken();
  const now = Date.now();
  const expiresAt = now + (remember ? REMEMBER_MS : SESSION_MS);

  db.prepare(`
    INSERT INTO sessions (user_id, token_hash, remember, created_at, expires_at, user_agent)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(userId, hashToken(rawToken), remember ? 1 : 0, now, expiresAt, String(req.get('user-agent') || '').slice(0, 220));

  // Opportunistic cleanup keeps the table small.
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  res.cookie(SESSION_COOKIE, rawToken, sessionCookieOptions(remember));
  return expiresAt;
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    sameSite: 'lax',
    secure: COOKIE_SECURE,
    path: '/'
  });
}

function cleanupExpiredAuthRows() {
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  db.prepare('DELETE FROM password_resets WHERE expires_at <= ? OR (used_at IS NOT NULL AND used_at <= ?)').run(now, now - 24 * 60 * 60 * 1000);
}

/* --------------------------------------------------------------------------
   In-memory rate limiting (per process; swap for Redis in a multi-instance setup)
   -------------------------------------------------------------------------- */
const rateBuckets = new Map();

function hitRateLimit(key, limit, windowMs) {
  const now = Date.now();
  let bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, bucket);
  }
  bucket.count += 1;
  if (bucket.count > limit) {
    return { limited: true, retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)) };
  }
  return { limited: false, retryAfterSeconds: 0 };
}

function resetRateLimit(key) {
  rateBuckets.delete(key);
}

setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) {
    if (bucket.resetAt <= now) rateBuckets.delete(key);
  }
}, 10 * 60 * 1000).unref();

/* --------------------------------------------------------------------------
   App & middleware
   -------------------------------------------------------------------------- */
const app = express();
app.disable('x-powered-by');
if (TRUST_PROXY) app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
  );
  next();
});

app.use(cookieParser());
app.use(express.json({ limit: '20kb' }));

// Reject cross-site state-changing API calls. SameSite=Lax cookies are the
// primary CSRF defence; this Origin/Sec-Fetch-Site check is a second layer.
app.use('/api', (req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();

  const origin = req.get('origin');
  if (origin) {
    const expected = `${req.protocol}://${req.get('host')}`;
    if (origin !== expected) {
      return res.status(403).json({ error: 'Cross-origin request blocked.' });
    }
  }
  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }
  return next();
});

/* --------------------------------------------------------------------------
   API helpers
   -------------------------------------------------------------------------- */
function requireApiAuth(req, res, next) {
  const auth = parseSessionFromRequest(req);
  if (!auth) {
    return res.status(401).json({ error: 'You need to sign in to continue.', code: 'UNAUTHENTICATED' });
  }
  req.auth = auth;
  return next();
}

function rateLimitResponse(res, result, message) {
  res.setHeader('Retry-After', String(result.retryAfterSeconds));
  return res.status(429).json({ error: message || 'Too many attempts. Please wait a few minutes and try again.' });
}

function clientKey(req) {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

/* --------------------------------------------------------------------------
   Auth API: sign-up
   -------------------------------------------------------------------------- */
app.post('/api/auth/signup', async (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const email = normalizeEmail(body.email);
    const name = normalizeName(body.name);
    const password = typeof body.password === 'string' ? body.password : '';

    const fields = {};
    if (!email) fields.email = 'Enter your email address.';
    else if (!isValidEmail(email)) fields.email = 'Enter a valid email address, like you@example.com.';
    if (name.length > 60) fields.name = 'Name must be 60 characters or fewer.';
    const passwordError = validatePassword(password);
    if (passwordError) fields.password = passwordError;

    if (Object.keys(fields).length) {
      return res.status(400).json({ error: 'Please fix the highlighted fields and try again.', fields });
    }

    const signupLimit = hitRateLimit(`signup:${clientKey(req)}`, 15, 60 * 60 * 1000);
    if (signupLimit.limited) return rateLimitResponse(res, signupLimit, 'Too many accounts were created from this device. Please try again later.');

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({
        error: 'An account with this email already exists. Sign in instead.',
        field: 'email',
        fields: { email: 'This email is already registered. Try signing in instead.' }
      });
    }

    const passwordHash = await hashPassword(password);
    const nowIso = new Date().toISOString();

    let result;
    try {
      result = db.prepare(
        'INSERT INTO users (email, name, password_hash, created_at, last_login_at) VALUES (?, ?, ?, ?, ?)'
      ).run(email, name, passwordHash, nowIso, nowIso);
    } catch (err) {
      // Handles the rare race where two sign-ups use the same email at once.
      if (String(err && err.message).includes('UNIQUE')) {
        return res.status(409).json({
          error: 'An account with this email already exists. Sign in instead.',
          field: 'email',
          fields: { email: 'This email is already registered. Try signing in instead.' }
        });
      }
      throw err;
    }

    const userId = Number(result.lastInsertRowid);
    createSession(req, res, userId, false);
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);

    return res.status(201).json({
      user: toPublicUser(userRow),
      next: sanitizeNextPath(body.next)
    });
  } catch (err) {
    return next(err);
  }
});

/* --------------------------------------------------------------------------
   Auth API: login / logout / me
   -------------------------------------------------------------------------- */
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const remember = body.remember === true;

    const fields = {};
    if (!email) fields.email = 'Enter your email address.';
    else if (!isValidEmail(email)) fields.email = 'Enter a valid email address, like you@example.com.';
    if (!password) fields.password = 'Enter your password.';
    if (Object.keys(fields).length) {
      return res.status(400).json({ error: 'Please fix the highlighted fields and try again.', fields });
    }

    const ip = clientKey(req);
    const ipLimit = hitRateLimit(`login-ip:${ip}`, 50, 15 * 60 * 1000);
    if (ipLimit.limited) return rateLimitResponse(res, ipLimit);
    const accountKey = `login:${ip}:${email}`;
    const accountLimit = hitRateLimit(accountKey, 12, 15 * 60 * 1000);
    if (accountLimit.limited) return rateLimitResponse(res, accountLimit);

    const userRow = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    let valid = false;
    if (userRow) {
      valid = await verifyPassword(password, userRow.password_hash);
    } else {
      // Perform comparable work for unknown accounts to reduce timing leaks.
      await verifyPassword(password, dummyPasswordHash);
    }

    if (!valid || !userRow) {
      return res.status(401).json({ error: 'Incorrect email or password. Please try again.' });
    }

    resetRateLimit(accountKey);

    const nowIso = new Date().toISOString();
    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(nowIso, userRow.id);
    createSession(req, res, userRow.id, remember);
    const freshUser = db.prepare('SELECT * FROM users WHERE id = ?').get(userRow.id);

    return res.json({
      user: toPublicUser(freshUser),
      next: sanitizeNextPath(body.next)
    });
  } catch (err) {
    return next(err);
  }
});

app.post('/api/auth/logout', (req, res) => {
  const auth = parseSessionFromRequest(req);
  if (auth) db.prepare('DELETE FROM sessions WHERE id = ?').run(auth.sessionId);
  clearSessionCookie(res);
  return res.json({ ok: true });
});

app.get('/api/auth/me', requireApiAuth, (req, res) => {
  return res.json({ user: toPublicUser(req.auth.user) });
});

/* --------------------------------------------------------------------------
   Auth API: forgot password + reset password
   -------------------------------------------------------------------------- */
app.post('/api/auth/forgot-password', (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const email = normalizeEmail(body.email);
    if (!email) {
      return res.status(400).json({ error: 'Enter your email address.', fields: { email: 'Enter your email address.' } });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Enter a valid email address.', fields: { email: 'Enter a valid email address, like you@example.com.' } });
    }

    const ip = clientKey(req);
    const ipLimit = hitRateLimit(`forgot-ip:${ip}`, 25, 15 * 60 * 1000);
    if (ipLimit.limited) return rateLimitResponse(res, ipLimit);
    const emailLimit = hitRateLimit(`forgot:${ip}:${email}`, 6, 15 * 60 * 1000);
    if (emailLimit.limited) return rateLimitResponse(res, emailLimit);

    const user = db.prepare('SELECT id, email FROM users WHERE email = ?').get(email);
    const genericMessage = 'If an account exists for that email, a password reset link has been sent.';
    let devResetUrl = null;

    if (user) {
      const rawToken = newToken();
      const now = Date.now();
      // Any older unused link for this account stops working immediately.
      db.prepare('UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(now, user.id);
      db.prepare(
        'INSERT INTO password_resets (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)'
      ).run(user.id, hashToken(rawToken), now, now + RESET_TOKEN_MS);

      const resetPath = `/reset.html?token=${encodeURIComponent(rawToken)}`;
      if (EXPOSE_DEV_RESET_LINK) devResetUrl = resetPath;
      if (!IS_PRODUCTION) {
        console.info(`[MediStore] Password reset link for ${user.email}: http://localhost:${PORT}${resetPath}`);
      }
      // Production email delivery belongs here (e.g. nodemailer, Resend, SES).
      // Never return the reset link to the browser in production.
    }

    return res.json({
      message: genericMessage,
      ...(devResetUrl ? { devResetUrl, devNotice: 'Local development mode: email delivery is not configured, so use this secure link to finish resetting your password.' } : {})
    });
  } catch (err) {
    return next(err);
  }
});

function findResetToken(rawToken) {
  if (typeof rawToken !== 'string' || rawToken.length < 20 || rawToken.length > 200) return null;
  const row = db.prepare(`
    SELECT pr.id, pr.user_id, pr.expires_at, pr.used_at, u.email
    FROM password_resets pr
    JOIN users u ON u.id = pr.user_id
    WHERE pr.token_hash = ?
  `).get(hashToken(rawToken));
  if (!row || row.used_at || row.expires_at <= Date.now()) return null;
  return row;
}

app.get('/api/auth/reset-password/validate', (req, res) => {
  const token = typeof req.query.token === 'string' ? req.query.token : '';
  const row = findResetToken(token);
  if (!row) {
    return res.json({ valid: false, error: 'This reset link is invalid or has expired. Request a new one.' });
  }
  return res.json({ valid: true, email: maskEmail(row.email) });
});

app.post('/api/auth/reset-password', async (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const token = typeof body.token === 'string' ? body.token : '';
    const password = typeof body.password === 'string' ? body.password : '';

    const fields = {};
    const passwordError = validatePassword(password);
    if (passwordError) fields.password = passwordError;
    if (!token) fields.token = 'Reset link is missing or invalid.';

    if (Object.keys(fields).length) {
      return res.status(400).json({ error: 'Please fix the highlighted fields and try again.', fields });
    }

    const resetLimit = hitRateLimit(`reset:${clientKey(req)}`, 25, 15 * 60 * 1000);
    if (resetLimit.limited) return rateLimitResponse(res, resetLimit);

    const row = findResetToken(token);
    if (!row) {
      return res.status(400).json({
        error: 'This reset link is invalid or has expired. Request a new one.',
        field: 'token',
        code: 'INVALID_TOKEN'
      });
    }

    const passwordHash = await hashPassword(password);
    const now = Date.now();

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(passwordHash, row.user_id);
      db.prepare('UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(now, row.user_id);
      // A password reset signs the account out everywhere.
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(row.user_id);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    return res.json({
      ok: true,
      email: row.email,
      message: 'Password updated. Sign in with your new password.'
    });
  } catch (err) {
    return next(err);
  }
});

// Unknown API routes always answer with JSON rather than the SPA.
app.use('/api', (req, res) => {
  return res.status(404).json({ error: 'API endpoint not found.' });
});

/* --------------------------------------------------------------------------
   Page routes & protected static files
   -------------------------------------------------------------------------- */
function requirePageAuth(req, res, next) {
  const auth = parseSessionFromRequest(req);
  if (!auth) {
    const nextPath = encodeURIComponent(req.originalUrl || '/');
    return res.redirect(302, `/login.html?next=${nextPath}`);
  }
  req.auth = auth;
  return next();
}

function redirectIfAuthenticated(req, res, next) {
  const auth = parseSessionFromRequest(req);
  if (auth && req.query.loggedOut !== '1') {
    return res.redirect(302, sanitizeNextPath(req.query.next));
  }
  return next();
}

app.get('/', requirePageAuth, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(VIEWS_DIR, 'index.html'));
});

app.get('/index.html', requirePageAuth, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(VIEWS_DIR, 'index.html'));
});

app.get(['/login.html', '/signup.html'], redirectIfAuthenticated, (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(PUBLIC_DIR, req.path));
});

app.use(express.static(PUBLIC_DIR, {
  index: false,
  etag: true,
  lastModified: true,
  setHeaders(res, filePath) {
    if (/\.(html|css|js|svg)$/i.test(filePath)) {
      // Always revalidate so deploys and auth updates take effect immediately.
      res.setHeader('Cache-Control', 'no-cache');
    }
  }
}));

app.use((req, res) => {
  if (req.method === 'GET' && !path.extname(req.path)) {
    // Friendly fallback for unknown page paths.
    const target = parseSessionFromRequest(req) ? '/' : '/login.html';
    return res.redirect(302, target);
  }
  return res.status(404).type('text/plain').send('Not found');
});

/* --------------------------------------------------------------------------
   Error handler
   -------------------------------------------------------------------------- */
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
    return res.status(400).json({ error: 'Invalid JSON request body.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request body is too large.' });
  }

  console.error('[MediStore] Unhandled error:', err);
  if (req.path.startsWith('/api')) {
    return res.status(500).json({ error: 'Something went wrong on the server. Please try again.' });
  }
  return res.status(500).type('text/plain').send('Something went wrong. Please try again.');
});

/* --------------------------------------------------------------------------
   Startup
   -------------------------------------------------------------------------- */
async function start() {
  dummyPasswordHash = await hashPassword('timing-guard-not-a-real-password-9f2a');
  cleanupExpiredAuthRows();
  setInterval(cleanupExpiredAuthRows, 60 * 60 * 1000).unref();

  const server = app.listen(PORT, HOST, () => {
    console.log(`MediStore running at http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
    console.log(`Environment: ${NODE_ENV} · database: ${DB_PATH}`);
    if (EXPOSE_DEV_RESET_LINK) {
      console.log('Password reset links are shown in the UI during local development.');
    }
  });

  const shutdown = () => {
    server.close(() => {
      try { db.close(); } catch (err) { /* ignore */ }
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start().catch((err) => {
  console.error('Failed to start MediStore:', err);
  process.exit(1);
});
