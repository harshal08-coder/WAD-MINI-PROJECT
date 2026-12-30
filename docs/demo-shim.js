/* ==========================================================================
   MediStore — static demo shim (GitHub Pages build only)
   --------------------------------------------------------------------------
   GitHub Pages can only host static files, so it cannot run server.js.
   The build script (scripts/build-pages.mjs) copies this file into docs/
   and loads it before auth-client.js on every page.

   It intercepts the same /api/auth/* requests that the Express server
   handles and emulates them in the browser with Web Crypto and localStorage,
   so the complete interface can be demonstrated online. This is a DEMO:
   accounts, password hashes and "sessions" live in this browser only and
   are not protected by a server. The real Node/Express + SQLite backend
   remains the source of truth in public/ and server.js.
   ========================================================================== */
(function (global) {
  'use strict';

  const BASE_PATH = (() => {
    const pathname = global.location.pathname || '/';
    return pathname.endsWith('/') ? pathname : pathname.replace(/[^/]*$/, '');
  })();
  global.MEDISTORE_BASE_PATH = BASE_PATH;

  const KEY_USERS = 'medistore_demo_users_v1';
  const KEY_RESETS = 'medistore_demo_resets_v1';
  const KEY_SESSION = 'medistore_demo_session_v1';

  const SESSION_MS = 12 * 60 * 60 * 1000;          // 12 hours
  const REMEMBER_MS = 30 * 24 * 60 * 60 * 1000;    // 30 days
  const RESET_MS = 30 * 60 * 1000;                 // 30 minutes
  const PBKDF2_ITERATIONS = 120000;
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

  /* ----- Storage helpers (safe if storage is blocked) ----- */
  function readJSON(storage, key, fallback) {
    try {
      const raw = storage.getItem(key);
      if (!raw) return fallback;
      const value = JSON.parse(raw);
      return value == null ? fallback : value;
    } catch (err) {
      return fallback;
    }
  }

  function writeJSON(storage, key, value) {
    try {
      storage.setItem(key, JSON.stringify(value));
      return true;
    } catch (err) {
      return false;
    }
  }

  function removeKey(storage, key) {
    try {
      storage.removeItem(key);
    } catch (err) {
      /* ignore */
    }
  }

  /* ----- Encoding / crypto helpers ----- */
  function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBytes(value) {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function randomToken() {
    const bytes = new Uint8Array(32);
    global.crypto.getRandomValues(bytes);
    return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  async function derivePassword(password, saltBytes, iterations) {
    const encoder = new TextEncoder();
    const keyMaterial = await global.crypto.subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await global.crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
      keyMaterial,
      256
    );
    return bytesToBase64(new Uint8Array(bits));
  }

  async function createPasswordRecord(password) {
    const salt = new Uint8Array(16);
    global.crypto.getRandomValues(salt);
    const hash = await derivePassword(password, salt, PBKDF2_ITERATIONS);
    return { salt: bytesToBase64(salt), hash, iterations: PBKDF2_ITERATIONS };
  }

  async function verifyPassword(password, user) {
    if (!user || !user.salt || !user.hash) return false;
    try {
      const actual = await derivePassword(password, base64ToBytes(user.salt), user.iterations || PBKDF2_ITERATIONS);
      return actual === user.hash;
    } catch (err) {
      return false;
    }
  }

  /* ----- Validation (mirrors server.js rules) ----- */
  function normalizeEmail(value) {
    return String(value == null ? '' : value).trim().toLowerCase();
  }

  function normalizeName(value) {
    return String(value == null ? '' : value).trim().replace(/\s+/g, ' ');
  }

  function isValidEmail(email) {
    return email.length <= 254 && EMAIL_RE.test(email);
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

  function toPublicUser(user) {
    return {
      id: user.id,
      email: user.email,
      name: user.name || '',
      initials: getInitials(user.name, user.email),
      createdAt: user.createdAt,
      lastLoginAt: user.lastLoginAt || null
    };
  }

  function sanitizeNext(raw) {
    if (typeof raw !== 'string') return BASE_PATH;
    const value = raw.trim();
    const relative = value.startsWith(BASE_PATH)
      ? value.slice(BASE_PATH.length)
      : value.replace(/^\/+/, '');
    if (relative === '' || relative === './' || relative === 'index.html') return BASE_PATH;
    if (/^index\.html(?:[?#][A-Za-z0-9_\-./?=&%#]*)?$/.test(relative)) return `${BASE_PATH}${relative}`;
    return BASE_PATH;
  }

  /* ----- Data access ----- */
  function getUsers() {
    const users = readJSON(global.localStorage, KEY_USERS, []);
    return Array.isArray(users) ? users : [];
  }

  function saveUsers(users) {
    writeJSON(global.localStorage, KEY_USERS, users);
  }

  function getResets() {
    const resets = readJSON(global.localStorage, KEY_RESETS, []);
    return Array.isArray(resets) ? resets : [];
  }

  function saveResets(resets) {
    writeJSON(global.localStorage, KEY_RESETS, resets);
  }

  function clearSession() {
    removeKey(global.localStorage, KEY_SESSION);
    removeKey(global.sessionStorage, KEY_SESSION);
  }

  function createSession(userId, remember) {
    clearSession();
    const now = Date.now();
    const session = {
      token: randomToken(),
      userId,
      remember: Boolean(remember),
      createdAt: now,
      expiresAt: now + (remember ? REMEMBER_MS : SESSION_MS)
    };
    writeJSON(remember ? global.localStorage : global.sessionStorage, KEY_SESSION, session);
  }

  function currentSession() {
    const candidates = [
      readJSON(global.localStorage, KEY_SESSION, null),
      readJSON(global.sessionStorage, KEY_SESSION, null)
    ];
    for (const session of candidates) {
      if (!session || !session.userId || !session.expiresAt) continue;
      if (session.expiresAt <= Date.now()) {
        clearSession();
        return null;
      }
      const user = getUsers().find((item) => item.id === session.userId);
      if (!user) {
        clearSession();
        return null;
      }
      return { session, user };
    }
    return null;
  }

  function findReset(rawToken) {
    if (typeof rawToken !== 'string' || rawToken.length < 20 || rawToken.length > 200) return null;
    const reset = getResets().find((item) => item.token === rawToken);
    if (!reset || reset.usedAt || reset.expiresAt <= Date.now()) return null;
    const user = getUsers().find((item) => item.id === reset.userId);
    if (!user) return null;
    return { reset, user };
  }

  /* ----- JSON response helper ----- */
  function json(status, data) {
    return new Response(JSON.stringify(data), {
      status,
      headers: { 'Content-Type': 'application/json; charset=utf-8' }
    });
  }

  /* ----- Auth endpoint handlers ----- */
  async function handleSignup(body) {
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
      return json(400, { error: 'Please fix the highlighted fields and try again.', fields });
    }

    const users = getUsers();
    if (users.some((item) => item.email === email)) {
      return json(409, {
        error: 'An account with this email already exists. Sign in instead.',
        field: 'email',
        fields: { email: 'This email is already registered. Try signing in instead.' }
      });
    }

    const record = await createPasswordRecord(password);
    const nowIso = new Date().toISOString();
    const id = users.reduce((max, item) => Math.max(max, Number(item.id) || 0), 0) + 1;
    const user = {
      id,
      email,
      name,
      salt: record.salt,
      hash: record.hash,
      iterations: record.iterations,
      createdAt: nowIso,
      lastLoginAt: nowIso
    };
    users.push(user);
    saveUsers(users);
    createSession(id, false);

    return json(201, { user: toPublicUser(user), next: sanitizeNext(body.next) });
  }

  async function handleLogin(body) {
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const remember = body.remember === true;

    const fields = {};
    if (!email) fields.email = 'Enter your email address.';
    else if (!isValidEmail(email)) fields.email = 'Enter a valid email address, like you@example.com.';
    if (!password) fields.password = 'Enter your password.';
    if (Object.keys(fields).length) {
      return json(400, { error: 'Please fix the highlighted fields and try again.', fields });
    }

    const users = getUsers();
    const user = users.find((item) => item.email === email);
    const valid = user ? await verifyPassword(password, user) : false;
    if (!valid || !user) {
      return json(401, { error: 'Incorrect email or password. Please try again.' });
    }

    user.lastLoginAt = new Date().toISOString();
    saveUsers(users);
    createSession(user.id, remember);

    return json(200, { user: toPublicUser(user), next: sanitizeNext(body.next) });
  }

  function handleLogout() {
    clearSession();
    return json(200, { ok: true });
  }

  function handleMe() {
    const current = currentSession();
    if (!current) {
      return json(401, { error: 'You need to sign in to continue.', code: 'UNAUTHENTICATED' });
    }
    return json(200, { user: toPublicUser(current.user) });
  }

  function handleForgot(body) {
    const email = normalizeEmail(body.email);
    if (!email) {
      return json(400, { error: 'Enter your email address.', fields: { email: 'Enter your email address.' } });
    }
    if (!isValidEmail(email)) {
      return json(400, {
        error: 'Enter a valid email address.',
        fields: { email: 'Enter a valid email address, like you@example.com.' }
      });
    }

    const genericMessage = 'If an account exists for that email, a password reset link has been sent.';
    const user = getUsers().find((item) => item.email === email);
    if (!user) return json(200, { message: genericMessage });

    const token = randomToken();
    const now = Date.now();
    const resets = getResets().map((item) => (
      item.userId === user.id && !item.usedAt ? { ...item, usedAt: now } : item
    ));
    resets.push({ token, userId: user.id, createdAt: now, expiresAt: now + RESET_MS, usedAt: null });
    saveResets(resets);

    return json(200, {
      message: genericMessage,
      devResetUrl: `${BASE_PATH}reset.html?token=${encodeURIComponent(token)}`,
      devNotice: 'Demo build: email delivery is not available here, so use this single-use link to finish resetting your password. It expires in 30 minutes.'
    });
  }

  function handleValidateReset(url) {
    const token = url.searchParams.get('token') || '';
    const found = findReset(token);
    if (!found) {
      return json(200, { valid: false, error: 'This reset link is invalid or has expired. Request a new one.' });
    }
    return json(200, { valid: true, email: maskEmail(found.user.email) });
  }

  async function handleReset(body) {
    const token = typeof body.token === 'string' ? body.token : '';
    const password = typeof body.password === 'string' ? body.password : '';

    const fields = {};
    const passwordError = validatePassword(password);
    if (passwordError) fields.password = passwordError;
    if (!token) fields.token = 'Reset link is missing or invalid.';
    if (Object.keys(fields).length) {
      return json(400, { error: 'Please fix the highlighted fields and try again.', fields });
    }

    const found = findReset(token);
    if (!found) {
      return json(400, {
        error: 'This reset link is invalid or has expired. Request a new one.',
        field: 'token',
        code: 'INVALID_TOKEN'
      });
    }

    const record = await createPasswordRecord(password);
    const users = getUsers();
    const user = users.find((item) => item.id === found.user.id);
    if (user) {
      user.salt = record.salt;
      user.hash = record.hash;
      user.iterations = record.iterations;
      saveUsers(users);
    }

    const now = Date.now();
    saveResets(getResets().map((item) => (
      item.userId === found.user.id && !item.usedAt ? { ...item, usedAt: now } : item
    )));
    clearSession();

    return json(200, {
      ok: true,
      email: found.user.email,
      message: 'Password updated. Sign in with your new password.'
    });
  }

  async function handleAuthRequest(method, pathname, url, body) {
    try {
      if (pathname === '/api/auth/signup' && method === 'POST') return await handleSignup(body);
      if (pathname === '/api/auth/login' && method === 'POST') return await handleLogin(body);
      if (pathname === '/api/auth/logout' && method === 'POST') return handleLogout();
      if (pathname === '/api/auth/me' && method === 'GET') return handleMe();
      if (pathname === '/api/auth/forgot-password' && method === 'POST') return handleForgot(body);
      if (pathname === '/api/auth/reset-password/validate' && method === 'GET') return handleValidateReset(url);
      if (pathname === '/api/auth/reset-password' && method === 'POST') return await handleReset(body);
      return json(404, { error: 'API endpoint not found.' });
    } catch (err) {
      console.error('[MediStore demo] auth request failed:', err);
      return json(500, { error: 'Something went wrong in this demo. Please try again.' });
    }
  }

  /* ----- Intercept /api/auth/* fetches before they reach the network ----- */
  const nativeFetch = typeof global.fetch === 'function' ? global.fetch.bind(global) : null;

  global.fetch = function demoFetch(input, init) {
    let url = null;
    try {
      const raw = typeof input === 'string' ? input : (input && input.url) || '';
      url = new URL(raw, global.location.href);
    } catch (err) {
      url = null;
    }

    if (url && url.origin === global.location.origin && url.pathname.startsWith('/api/auth/')) {
      const method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      let body = {};
      if (init && typeof init.body === 'string') {
        try {
          body = JSON.parse(init.body);
        } catch (err) {
          body = {};
        }
      }
      return handleAuthRequest(method, url.pathname, url, body);
    }

    if (nativeFetch) return nativeFetch(input, init);
    return Promise.reject(new TypeError('Network requests are unavailable in this demo.'));
  };

  /* ----- Clearly label the static demo in the page footers ----- */
  function addDemoNotice() {
    const footnote = document.querySelector('.login-footnote span');
    if (footnote) {
      footnote.textContent = 'Demo build: sign-in runs entirely in this browser. Pharmacy records stay on this device.';
    }

    document.querySelectorAll('.login-copy').forEach((footer) => {
      const spans = footer.querySelectorAll('span');
      const last = spans[spans.length - 1];
      if (last && /protected by secure sessions/i.test(last.textContent)) {
        last.textContent = 'Static demo build';
      }
    });

    document.querySelectorAll('.auth-footer').forEach((footer) => {
      if (footer.querySelector('.demo-build-tag')) return;
      const tag = document.createElement('span');
      tag.className = 'demo-build-tag';
      tag.textContent = 'Static demo build';
      tag.style.fontWeight = '700';
      footer.append(' \u00b7 ', tag);
    });

    const appFooter = document.querySelector('.app-footer');
    if (appFooter && !appFooter.querySelector('.demo-build-tag')) {
      const dot = document.createElement('span');
      dot.className = 'footer-dot';
      dot.setAttribute('aria-hidden', 'true');
      dot.innerHTML = '&bull;';
      const tag = document.createElement('span');
      tag.className = 'demo-build-tag';
      tag.textContent = 'Static demo build \u2014 sign-in runs in this browser';
      appFooter.append(dot, tag);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', addDemoNotice);
  } else {
    addDemoNotice();
  }
})(window);
