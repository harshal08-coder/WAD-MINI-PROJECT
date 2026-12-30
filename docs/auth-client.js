/* ==========================================================================
   MediStore — Auth client helpers
   Thin fetch wrapper + safe local storage of non-sensitive "previous account"
   previews. Raw passwords and session tokens are never stored in JavaScript
   storage: the backend hashes passwords and keeps sessions in HttpOnly cookies.
   ========================================================================== */
(function (global) {
  'use strict';

  const KNOWN_ACCOUNTS_KEY = 'medistore_known_accounts_v1';
  const AUTH_EVENT_KEY = 'medistore_auth_event_v1';
  const AUTH_CHANNEL_NAME = 'medistore_auth';
  const MAX_KNOWN_ACCOUNTS = 8;

  // Hosted demo builds can define window.MEDISTORE_BASE_PATH (for example
  // "/WAD-MINI-PROJECT/") before this script loads so post-login redirects
  // stay inside the sub-folder. The standard Node deployment uses "/".
  const BASE_PATH = (() => {
    const raw = typeof global.MEDISTORE_BASE_PATH === 'string' && global.MEDISTORE_BASE_PATH.trim()
      ? global.MEDISTORE_BASE_PATH.trim()
      : '/';
    return raw.endsWith('/') ? raw : `${raw}/`;
  })();

  function homePath() {
    return BASE_PATH;
  }

  /* ----- Local storage helpers (storage may be blocked in private modes) ----- */
  function readLocal(key) {
    try {
      return global.localStorage.getItem(key);
    } catch (err) {
      return null;
    }
  }

  function writeLocal(key, value) {
    try {
      global.localStorage.setItem(key, value);
      return true;
    } catch (err) {
      return false;
    }
  }

  function removeLocal(key) {
    try {
      global.localStorage.removeItem(key);
    } catch (err) {
      /* ignore */
    }
  }

  /* ----- API wrapper ----- */
  async function api(path, options = {}) {
    const fetchOptions = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' }
    };

    if (options.body !== undefined) {
      fetchOptions.headers['Content-Type'] = 'application/json';
      fetchOptions.body = JSON.stringify(options.body);
    }

    let response;
    try {
      response = await fetch(path, fetchOptions);
    } catch (err) {
      return {
        ok: false,
        status: 0,
        data: { error: 'We could not reach the server. Check your connection and try again.' }
      };
    }

    let data = {};
    const contentType = response.headers.get('content-type') || '';
    if (response.status !== 204) {
      if (contentType.includes('application/json')) {
        try {
          data = await response.json();
        } catch (err) {
          data = {};
        }
      } else {
        try {
          const text = await response.text();
          if (text) data = { error: text };
        } catch (err) {
          data = {};
        }
      }
    }

    return { ok: response.ok, status: response.status, data: data || {} };
  }

  function authAction(path, body) {
    return api(path, { method: 'POST', body: body || {} });
  }

  function signup(payload) {
    return authAction('/api/auth/signup', payload);
  }

  async function login(payload) {
    const result = await authAction('/api/auth/login', payload);
    if (result.ok) broadcastAuthEvent('login');
    return result;
  }

  async function logout() {
    const result = await authAction('/api/auth/logout', {});
    if (result.ok) broadcastAuthEvent('logout');
    return result;
  }

  function forgotPassword(email) {
    return authAction('/api/auth/forgot-password', { email });
  }

  function validateResetToken(token) {
    return api(`/api/auth/reset-password/validate?token=${encodeURIComponent(token || '')}`);
  }

  function resetPassword(payload) {
    return authAction('/api/auth/reset-password', payload);
  }

  async function fetchMe() {
    const result = await api('/api/auth/me');
    if (result.ok && result.data && result.data.user) return result.data.user;
    return null;
  }

  /* ----- Cross-tab auth events (sign-out / sign-in) ----- */
  let channel = null;
  try {
    if (typeof global.BroadcastChannel === 'function') channel = new global.BroadcastChannel(AUTH_CHANNEL_NAME);
  } catch (err) {
    channel = null;
  }

  function broadcastAuthEvent(type, detail) {
    const message = { type: String(type || ''), at: Date.now(), detail: detail || null };
    if (channel) {
      try {
        channel.postMessage(message);
      } catch (err) {
        /* ignore */
      }
    }
    // localStorage "storage" events are a fallback for browsers without
    // BroadcastChannel. The value is harmless and not a credential.
    writeLocal(AUTH_EVENT_KEY, JSON.stringify(message));
  }

  function onAuthEvent(callback) {
    if (typeof callback !== 'function') return function () {};
    const deliver = (event) => {
      if (event && typeof event === 'object' && event.type) callback(event);
    };
    if (channel) channel.addEventListener('message', (event) => deliver(event.data));
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('storage', (event) => {
        if (event.key !== AUTH_EVENT_KEY || !event.newValue) return;
        try {
          deliver(JSON.parse(event.newValue));
        } catch (err) {
          /* ignore malformed events */
        }
      });
    }
    return function unsubscribe() {
      /* listeners live for the page lifetime; kept for API symmetry */
    };
  }

  /* ----- Display names & initials ----- */
  function prettifyLocalPart(email) {
    const local = String(email || '').split('@')[0].replace(/[._-]+/g, ' ').trim();
    if (!local) return 'MediStore User';
    return local.split(/\s+/).filter(Boolean).map((word) => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
  }

  function getDisplayName(userOrName, emailFallback) {
    let name = '';
    let email = emailFallback || '';
    if (userOrName && typeof userOrName === 'object') {
      name = userOrName.name || '';
      email = userOrName.email || email;
    } else if (typeof userOrName === 'string') {
      name = userOrName;
    }
    const clean = String(name || '').trim();
    if (clean) return clean;
    return prettifyLocalPart(email);
  }

  function getInitials(userOrName, emailFallback) {
    let user = {};
    let email = emailFallback || '';
    if (userOrName && typeof userOrName === 'object') {
      user = userOrName;
      email = userOrName.email || email;
    } else if (typeof userOrName === 'string') {
      user = { name: userOrName };
    }

    const name = String(user.name || '').trim();
    if (name) {
      const parts = name.split(/\s+/).filter(Boolean);
      if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
      return name.slice(0, 2).toUpperCase();
    }

    const local = String(email || '').split('@')[0].replace(/[^a-zA-Z0-9]+/g, ' ').trim();
    const parts = local.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    if (local) return local.slice(0, 2).toUpperCase();
    return (String(email || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 2) || 'MS').toUpperCase();
  }

  /* ----- Previous accounts (non-sensitive previews only) ----- */
  function normalizeIso(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? new Date().toISOString() : date.toISOString();
  }

  function getKnownAccounts() {
    const raw = readLocal(KNOWN_ACCOUNTS_KEY);
    if (!raw) return [];
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return [];
    }
    if (!Array.isArray(parsed)) return [];

    const seen = new Set();
    const accounts = [];
    parsed.forEach((item) => {
      if (!item || typeof item !== 'object') return;
      const email = String(item.email || '').trim().toLowerCase();
      if (!email || seen.has(email)) return;
      seen.add(email);
      const name = String(item.name || '').trim() || prettifyLocalPart(email);
      const initials = String(item.initials || '').trim().slice(0, 2).toUpperCase() || getInitials({ name }, email);
      accounts.push({
        email,
        name,
        initials,
        lastSignInAt: normalizeIso(item.lastSignInAt)
      });
    });

    accounts.sort((a, b) => new Date(b.lastSignInAt).getTime() - new Date(a.lastSignInAt).getTime());
    return accounts.slice(0, MAX_KNOWN_ACCOUNTS);
  }

  function saveKnownAccounts(accounts) {
    return writeLocal(KNOWN_ACCOUNTS_KEY, JSON.stringify(accounts.slice(0, MAX_KNOWN_ACCOUNTS)));
  }

  // Stores only { name, email, initials, lastSignInAt } — never passwords or tokens.
  function upsertKnownAccount(user, lastSignInAt) {
    if (!user || !user.email) return getKnownAccounts();
    const email = String(user.email).trim().toLowerCase();
    const entry = {
      email,
      name: getDisplayName(user),
      initials: getInitials(user),
      lastSignInAt: normalizeIso(lastSignInAt || user.lastLoginAt || new Date().toISOString())
    };
    const accounts = getKnownAccounts().filter((item) => item.email !== email);
    accounts.unshift(entry);
    const trimmed = accounts.slice(0, MAX_KNOWN_ACCOUNTS);
    saveKnownAccounts(trimmed);
    return trimmed;
  }

  function removeKnownAccount(email) {
    const target = String(email || '').trim().toLowerCase();
    const accounts = getKnownAccounts().filter((item) => item.email !== target);
    saveKnownAccounts(accounts);
    return accounts;
  }

  function clearKnownAccounts() {
    removeLocal(KNOWN_ACCOUNTS_KEY);
  }

  function formatLastSignIn(iso) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return 'Previously signed in';

    let diff = Date.now() - date.getTime();
    if (diff < 0) diff = 0;
    const minutes = Math.floor(diff / 60000);
    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes} min ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours} hr${hours === 1 ? '' : 's'} ago`;
    const days = Math.floor(hours / 24);
    if (days === 1) return 'Yesterday';
    if (days < 7) return `${days} days ago`;

    const sameYear = date.getFullYear() === new Date().getFullYear();
    return date.toLocaleDateString(undefined, sameYear
      ? { day: 'numeric', month: 'short' }
      : { day: 'numeric', month: 'short', year: 'numeric' });
  }

  /* ----- Redirect safety ----- */
  function sanitizeNext(raw) {
    const home = homePath();
    if (typeof raw !== 'string') return home;
    const value = raw.trim();
    const relative = value.startsWith(home)
      ? value.slice(home.length)
      : value.replace(/^\/+/, '');
    if (relative === '' || relative === './' || relative === 'index.html') return home;
    if (/^index\.html(?:[?#][A-Za-z0-9_\-./?=&%#]*)?$/.test(relative)) return `${home}${relative}`;
    return home;
  }

  function getNextFromQuery(search) {
    try {
      const source = search == null ? global.location.search : search;
      return sanitizeNext(new URLSearchParams(source).get('next'));
    } catch (err) {
      return '/';
    }
  }

  function withQuery(page, params) {
    const query = new URLSearchParams();
    Object.keys(params || {}).forEach((key) => {
      const value = params[key];
      if (value !== undefined && value !== null && value !== '') query.set(key, value);
    });
    const qs = query.toString();
    return qs ? `${page}?${qs}` : page;
  }

  global.MediStoreAuth = Object.freeze({
    KNOWN_ACCOUNTS_KEY,
    api,
    signup,
    login,
    logout,
    fetchMe,
    forgotPassword,
    validateResetToken,
    resetPassword,
    broadcastAuthEvent,
    onAuthEvent,
    getDisplayName,
    getInitials,
    getKnownAccounts,
    upsertKnownAccount,
    removeKnownAccount,
    clearKnownAccounts,
    formatLastSignIn,
    homePath,
    sanitizeNext,
    getNextFromQuery,
    withQuery
  });
})(window);
