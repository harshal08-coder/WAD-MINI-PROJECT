/* ==========================================================================
   MediStore — Shared UI helpers for the auth pages
   Notices, inline field errors, button spinners, password visibility toggles
   and the password strength meter.
   ========================================================================== */
(function (global) {
  'use strict';

  const NOTICE_ICONS = {
    success: '#i-check-circle',
    warning: '#i-alert-triangle',
    error: '#i-alert-circle',
    info: '#i-info'
  };

  const STRENGTH_META = {
    0: { label: 'Enter a password', level: 'none', hint: 'Use at least 8 characters with a letter and a number.' },
    1: { label: 'Weak', level: 'weak', hint: 'Too weak — use at least 8 characters with a letter and a number.' },
    2: { label: 'Fair', level: 'fair', hint: 'Fair — add length, capitals or a symbol to strengthen it.' },
    3: { label: 'Good', level: 'good', hint: 'Good — add a symbol or more length for a strong password.' },
    4: { label: 'Strong', level: 'strong', hint: 'Strong password — ready to use.' }
  };

  function escapeHTML(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[ch]));
  }

  function setFooterYear(element) {
    if (element) element.textContent = String(new Date().getFullYear());
  }

  /* ----- Notices ----- */
  function showNotice(noticeEl, type, message) {
    if (!noticeEl) return;
    const iconUse = noticeEl.querySelector('use');
    const textEl = noticeEl.querySelector('p, [data-notice-text]');
    if (!message) {
      noticeEl.hidden = true;
      if (textEl) textEl.textContent = '';
      return;
    }
    const tone = NOTICE_ICONS[type] ? type : 'info';
    noticeEl.className = `login-notice login-notice--${tone}`;
    if (iconUse) iconUse.setAttribute('href', NOTICE_ICONS[tone]);
    if (textEl) textEl.textContent = message;
    noticeEl.hidden = false;
  }

  function hideNotice(noticeEl) {
    showNotice(noticeEl, 'info', '');
  }

  /* ----- Inline field errors ----- */
  function setFieldError(input, errorEl, message) {
    if (errorEl) {
      errorEl.textContent = message;
      errorEl.hidden = false;
    }
    if (input) input.setAttribute('aria-invalid', 'true');
  }

  function clearFieldError(input, errorEl) {
    if (input) input.removeAttribute('aria-invalid');
    if (errorEl) {
      errorEl.hidden = true;
      errorEl.textContent = '';
    }
  }

  /* ----- Form-level error banner ----- */
  function showFormError(errorEl, message) {
    if (!errorEl) return;
    const textEl = errorEl.querySelector('[data-error-text], span:last-child') || errorEl;
    if (textEl !== errorEl) textEl.textContent = message;
    else errorEl.textContent = message;
    errorEl.hidden = false;
    errorEl.classList.remove('is-shaking');
    // Restart the shake animation if the banner is already visible.
    void errorEl.offsetWidth;
    errorEl.classList.add('is-shaking');
  }

  function hideFormError(errorEl) {
    if (!errorEl) return;
    errorEl.hidden = true;
    errorEl.classList.remove('is-shaking');
    const textEl = errorEl.querySelector('[data-error-text], span:last-child');
    if (textEl && textEl !== errorEl) textEl.textContent = '';
  }

  /* ----- Button loading state (uses .login-submit / .login-spinner CSS) ----- */
  function setButtonLoading(button, loading, loadingLabel) {
    if (!button) return;
    const label = button.querySelector('.login-submit-label');
    if (label && !button.dataset.defaultLabel) button.dataset.defaultLabel = label.textContent;
    button.disabled = Boolean(loading);
    button.classList.toggle('is-loading', Boolean(loading));
    button.setAttribute('aria-busy', loading ? 'true' : 'false');
    if (label) {
      label.textContent = loading
        ? (loadingLabel || button.dataset.loadingLabel || 'Please wait\u2026')
        : (button.dataset.defaultLabel || label.textContent);
    }
  }

  /* ----- Show / hide password ----- */
  function bindPasswordToggle(button, input) {
    if (!button || !input) return;
    const iconUse = button.querySelector('use');
    button.addEventListener('click', () => {
      const willShow = input.type === 'password';
      input.type = willShow ? 'text' : 'password';
      button.setAttribute('aria-pressed', willShow ? 'true' : 'false');
      button.setAttribute('aria-label', willShow ? 'Hide password' : 'Show password');
      button.title = willShow ? 'Hide password' : 'Show password';
      if (iconUse) iconUse.setAttribute('href', willShow ? '#i-eye-off' : '#i-eye');
    });
  }

  /* ----- Password strength ----- */
  function evaluatePassword(password) {
    const value = String(password || '');
    if (!value) {
      return { score: 0, label: STRENGTH_META[0].label, level: STRENGTH_META[0].level, hint: STRENGTH_META[0].hint, valid: false };
    }

    let raw = 0;
    if (value.length >= 8) raw += 1;
    if (value.length >= 12) raw += 1;
    if (/[a-z]/.test(value) && /[A-Z]/.test(value)) raw += 1;
    if (/\d/.test(value)) raw += 1;
    if (/[^A-Za-z0-9]/.test(value)) raw += 1;

    const valid = value.length >= 8 && value.length <= 128 && /[A-Za-z]/.test(value) && /\d/.test(value);
    const score = valid ? Math.min(4, Math.max(2, raw)) : 1;
    const meta = STRENGTH_META[score];
    return { score, label: meta.label, level: meta.level, hint: meta.hint, valid };
  }

  // root has [data-password-strength] and optionally [data-strength-value],
  // [data-strength-hint] and [data-rule] checklist items.
  function bindPasswordStrength(input, root) {
    if (!input || !root) return { update() {}, getStrength() { return evaluatePassword(input.value); } };
    const valueEl = root.querySelector('[data-strength-value]');
    const hintEl = root.querySelector('[data-strength-hint]');
    const rules = Array.from(root.querySelectorAll('[data-rule]')).map((el) => {
      const name = el.dataset.rule;
      if (name === 'length') return { el, test: (value) => value.length >= 8 && value.length <= 128 };
      if (name === 'mix') return { el, test: (value) => /[A-Za-z]/.test(value) && /\d/.test(value) };
      if (name === 'case') return { el, test: (value) => /[a-z]/.test(value) && /[A-Z]/.test(value) };
      if (name === 'symbol') return { el, test: (value) => /[^A-Za-z0-9]/.test(value) };
      return null;
    }).filter(Boolean);

    const update = () => {
      const value = input.value;
      const strength = evaluatePassword(value);
      root.dataset.score = String(strength.score);
      root.dataset.level = strength.level;
      if (valueEl) valueEl.textContent = strength.label;
      if (hintEl) hintEl.textContent = strength.hint;
      rules.forEach((rule) => rule.el.classList.toggle('is-met', Boolean(value) && rule.test(value)));
    };

    input.addEventListener('input', update);
    update();
    return { update, getStrength: () => evaluatePassword(input.value) };
  }

  /* ----- Basic checks (mirror the server rules for instant feedback) ----- */
  function isValidEmail(value) {
    const email = String(value || '').trim();
    return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
  }

  function validatePassword(value) {
    const password = typeof value === 'string' ? value : '';
    if (!password) return 'Enter a password.';
    if (password.length < 8) return 'Password must be at least 8 characters long.';
    if (password.length > 128) return 'Password must be 128 characters or fewer.';
    if (!/[A-Za-z]/.test(password) || !/\d/.test(password)) {
      return 'Password must include at least one letter and one number.';
    }
    return '';
  }

  global.AuthUI = Object.freeze({
    escapeHTML,
    setFooterYear,
    showNotice,
    hideNotice,
    setFieldError,
    clearFieldError,
    showFormError,
    hideFormError,
    setButtonLoading,
    bindPasswordToggle,
    evaluatePassword,
    bindPasswordStrength,
    isValidEmail,
    validatePassword
  });
})(window);
