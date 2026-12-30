/* ==========================================================================
   MediStore — Create account page behaviour
   Optional name, email, password with show/hide + strength meter, confirmation
   and inline server validation. A successful sign-up starts a secure session.
   ========================================================================== */
(function () {
  'use strict';

  const Auth = window.MediStoreAuth;
  const UI = window.AuthUI;
  const $ = (selector, root = document) => root.querySelector(selector);

  const form = $('#signup-form');
  if (!form) return;

  const nameInput = $('#signup-name');
  const emailInput = $('#signup-email');
  const passwordInput = $('#signup-password');
  const confirmInput = $('#signup-confirm');
  const toggleBtn = $('#toggle-password-btn');
  const toggleConfirmBtn = $('#toggle-confirm-btn');
  const strengthRoot = $('#password-strength');
  const errorName = $('#error-name');
  const errorEmail = $('#error-email');
  const errorPassword = $('#error-password');
  const errorConfirm = $('#error-confirm');
  const formError = $('#signup-form-error');
  const noticeEl = $('#signup-notice');
  const submitBtn = $('#signup-submit');
  const loginLink = $('[data-login-link]');
  const yearEl = $('#signup-year');

  const params = new URLSearchParams(window.location.search);
  const nextPath = Auth ? Auth.getNextFromQuery() : '/';
  const nextParam = Auth && nextPath !== Auth.homePath() ? nextPath : '';
  const defaultSubmitLabel = 'Create my account';
  let isSubmitting = false;

  function clearFieldError(input, errorEl) {
    if (UI) UI.clearFieldError(input, errorEl);
    else {
      if (input) input.removeAttribute('aria-invalid');
      if (errorEl) { errorEl.hidden = true; errorEl.textContent = ''; }
    }
  }

  function setFieldError(input, errorEl, message) {
    if (UI) UI.setFieldError(input, errorEl, message);
    else {
      if (errorEl) { errorEl.textContent = message; errorEl.hidden = false; }
      if (input) input.setAttribute('aria-invalid', 'true');
    }
  }

  function setLoading(loading) {
    isSubmitting = loading;
    submitBtn.disabled = loading;
    submitBtn.classList.toggle('is-loading', loading);
    submitBtn.setAttribute('aria-busy', loading ? 'true' : 'false');
    const label = submitBtn.querySelector('.login-submit-label');
    if (label) label.textContent = loading ? 'Creating your account\u2026' : defaultSubmitLabel;
    nameInput.readOnly = loading;
    emailInput.readOnly = loading;
    passwordInput.readOnly = loading;
    confirmInput.readOnly = loading;
    toggleBtn.disabled = loading;
    toggleConfirmBtn.disabled = loading;
    form.setAttribute('aria-busy', loading ? 'true' : 'false');
  }

  function validate() {
    let firstInvalid = null;

    const name = nameInput.value.trim();
    if (name.length > 60) {
      setFieldError(nameInput, errorName, 'Name must be 60 characters or fewer.');
      firstInvalid = nameInput;
    } else {
      clearFieldError(nameInput, errorName);
    }

    const email = emailInput.value.trim();
    if (!email) {
      setFieldError(emailInput, errorEmail, 'Enter your email address.');
      if (!firstInvalid) firstInvalid = emailInput;
    } else if (!UI.isValidEmail(email)) {
      setFieldError(emailInput, errorEmail, 'Enter a valid email address, like you@example.com.');
      if (!firstInvalid) firstInvalid = emailInput;
    } else {
      clearFieldError(emailInput, errorEmail);
    }

    const passwordError = UI.validatePassword(passwordInput.value);
    if (passwordError) {
      setFieldError(passwordInput, errorPassword, passwordError);
      if (!firstInvalid) firstInvalid = passwordInput;
    } else {
      clearFieldError(passwordInput, errorPassword);
    }

    if (!confirmInput.value) {
      setFieldError(confirmInput, errorConfirm, 'Re-enter your password to confirm it.');
      if (!firstInvalid) firstInvalid = confirmInput;
    } else if (confirmInput.value !== passwordInput.value) {
      setFieldError(confirmInput, errorConfirm, 'Passwords do not match. Try typing them again.');
      if (!firstInvalid) firstInvalid = confirmInput;
    } else {
      clearFieldError(confirmInput, errorConfirm);
    }

    if (firstInvalid) {
      firstInvalid.focus({ preventScroll: true });
      return false;
    }
    return true;
  }

  function applyServerFields(fields) {
    if (!fields || typeof fields !== 'object') return null;
    let firstInvalid = null;
    if (fields.name) {
      setFieldError(nameInput, errorName, fields.name);
      firstInvalid = firstInvalid || nameInput;
    }
    if (fields.email) {
      setFieldError(emailInput, errorEmail, fields.email);
      firstInvalid = firstInvalid || emailInput;
    }
    if (fields.password) {
      setFieldError(passwordInput, errorPassword, fields.password);
      firstInvalid = firstInvalid || passwordInput;
    }
    return firstInvalid;
  }

  function init() {
    if (yearEl) yearEl.textContent = String(new Date().getFullYear());

    if (!Auth || !UI) {
      if (formError) {
        const text = $('#signup-form-error-text');
        if (text) text.textContent = 'Account creation is unavailable because the authentication scripts could not load. Refresh the page to try again.';
        formError.hidden = false;
      }
      submitBtn.disabled = true;
      return;
    }

    const presetEmail = (params.get('email') || '').trim().toLowerCase();
    if (presetEmail) emailInput.value = presetEmail;

    function updateLoginLink() {
      if (!loginLink) return;
      const currentEmail = emailInput.value.trim();
      loginLink.href = Auth.withQuery('login.html', {
        next: nextParam,
        email: currentEmail && UI.isValidEmail(currentEmail) ? currentEmail : ''
      });
    }
    updateLoginLink();
    emailInput.addEventListener('input', updateLoginLink);

    UI.bindPasswordToggle(toggleBtn, passwordInput);
    UI.bindPasswordToggle(toggleConfirmBtn, confirmInput);
    UI.bindPasswordStrength(passwordInput, strengthRoot);

    window.setTimeout(() => nameInput.focus({ preventScroll: true }), 80);

    /* ----- Clear errors as the user edits ----- */
    nameInput.addEventListener('input', () => {
      clearFieldError(nameInput, errorName);
      UI.hideFormError(formError);
    });

    emailInput.addEventListener('input', () => {
      clearFieldError(emailInput, errorEmail);
      UI.hideFormError(formError);
    });

    passwordInput.addEventListener('input', () => {
      clearFieldError(passwordInput, errorPassword);
      UI.hideFormError(formError);
      if (confirmInput.value) clearFieldError(confirmInput, errorConfirm);
    });

    confirmInput.addEventListener('input', () => {
      clearFieldError(confirmInput, errorConfirm);
      UI.hideFormError(formError);
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (isSubmitting) return;

      UI.hideFormError(formError);
      UI.hideNotice(noticeEl);
      if (!validate()) return;

      setLoading(true);
      const result = await Auth.signup({
        name: nameInput.value.trim(),
        email: emailInput.value.trim().toLowerCase(),
        password: passwordInput.value,
        next: nextPath
      });

      if (result.ok && result.data && result.data.user) {
        Auth.upsertKnownAccount(result.data.user, result.data.user.lastLoginAt || new Date().toISOString());
        const destination = Auth.sanitizeNext(result.data.next || nextPath);
        window.location.replace(destination);
        return;
      }

      setLoading(false);
      const data = result.data || {};
      const firstInvalid = applyServerFields(data.fields);
      const message = data.error || 'We could not create your account. Please try again.';
      UI.showFormError(formError, message);

      if (firstInvalid) {
        firstInvalid.focus({ preventScroll: true });
        if (firstInvalid === passwordInput) passwordInput.select();
      } else if (result.status === 409) {
        emailInput.focus({ preventScroll: true });
        emailInput.select();
      }
    });
  }

  init();
})();
