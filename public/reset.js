/* ==========================================================================
   MediStore — Reset password page behaviour
   Validates the single-use token from the link, checks the new password and
   its confirmation, then submits it to the backend and shows a success state.
   ========================================================================== */
(function () {
  'use strict';

  const Auth = window.MediStoreAuth;
  const UI = window.AuthUI;
  const $ = (selector, root = document) => root.querySelector(selector);

  const form = $('#reset-form');
  if (!form) return;

  const stateLoading = $('#reset-loading');
  const stateInvalid = $('#reset-invalid');
  const stateForm = $('#reset-form-state');
  const stateSuccess = $('#reset-success');
  const invalidText = $('#reset-invalid-text');
  const requestNewLink = $('#request-new-link');
  const accountChip = $('#reset-account-chip');
  const accountEmail = $('#reset-account-email');
  const passwordInput = $('#reset-password');
  const confirmInput = $('#reset-confirm');
  const toggleBtn = $('#toggle-password-btn');
  const toggleConfirmBtn = $('#toggle-confirm-btn');
  const strengthRoot = $('#password-strength');
  const errorPassword = $('#error-password');
  const errorConfirm = $('#error-confirm');
  const formError = $('#reset-form-error');
  const submitBtn = $('#reset-submit');
  const goToLogin = $('#go-to-login');
  const footerLinks = $('#reset-footer-links');
  const loginLinks = Array.from(form.ownerDocument.querySelectorAll('[data-login-link]'));
  const yearEl = $('#reset-year');

  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  const nextPath = Auth ? Auth.getNextFromQuery() : '/';
  const nextParam = Auth && nextPath !== Auth.homePath() ? nextPath : '';
  let isSubmitting = false;
  let isReady = false;

  function setLoading(loading) {
    isSubmitting = loading;
    UI.setButtonLoading(submitBtn, loading, 'Updating password\u2026');
    passwordInput.readOnly = loading;
    confirmInput.readOnly = loading;
    toggleBtn.disabled = loading;
    toggleConfirmBtn.disabled = loading;
    form.setAttribute('aria-busy', loading ? 'true' : 'false');
  }

  function showState(target) {
    [stateLoading, stateInvalid, stateForm, stateSuccess].forEach((section) => {
      if (section) section.hidden = section !== target;
    });
    // Invalid and success states already contain their own next-step buttons.
    if (footerLinks) footerLinks.hidden = target === stateInvalid || target === stateSuccess;
  }

  function setLoginLinks(includeResetFlag) {
    const base = Auth.withQuery('login.html', {
      next: nextParam,
      reset: includeResetFlag ? '1' : ''
    });
    loginLinks.forEach((link) => { link.href = base; });
    if (goToLogin) goToLogin.href = base;
  }

  function showInvalid(message) {
    isReady = false;
    showState(stateInvalid);
    if (invalidText) {
      invalidText.textContent = message || 'This reset link is invalid or has expired. Request a new one to continue.';
    }
    const forgotHref = Auth.withQuery('forgot-password.html', { next: nextParam });
    if (requestNewLink) requestNewLink.href = forgotHref;
    window.setTimeout(() => { if (requestNewLink) requestNewLink.focus({ preventScroll: true }); }, 60);
  }

  function validate() {
    let firstInvalid = null;

    const passwordError = UI.validatePassword(passwordInput.value);
    if (passwordError) {
      UI.setFieldError(passwordInput, errorPassword, passwordError);
      firstInvalid = passwordInput;
    } else {
      UI.clearFieldError(passwordInput, errorPassword);
    }

    if (!confirmInput.value) {
      UI.setFieldError(confirmInput, errorConfirm, 'Re-enter your new password to confirm it.');
      if (!firstInvalid) firstInvalid = confirmInput;
    } else if (confirmInput.value !== passwordInput.value) {
      UI.setFieldError(confirmInput, errorConfirm, 'Passwords do not match. Try typing them again.');
      if (!firstInvalid) firstInvalid = confirmInput;
    } else {
      UI.clearFieldError(confirmInput, errorConfirm);
    }

    if (firstInvalid) {
      firstInvalid.focus({ preventScroll: true });
      return false;
    }
    return true;
  }

  function bindForm() {
    UI.bindPasswordToggle(toggleBtn, passwordInput);
    UI.bindPasswordToggle(toggleConfirmBtn, confirmInput);
    UI.bindPasswordStrength(passwordInput, strengthRoot);

    passwordInput.addEventListener('input', () => {
      UI.clearFieldError(passwordInput, errorPassword);
      UI.hideFormError(formError);
      if (confirmInput.value) UI.clearFieldError(confirmInput, errorConfirm);
    });

    confirmInput.addEventListener('input', () => {
      UI.clearFieldError(confirmInput, errorConfirm);
      UI.hideFormError(formError);
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (isSubmitting || !isReady) return;

      UI.hideFormError(formError);
      if (!validate()) return;

      setLoading(true);
      const result = await Auth.resetPassword({ token, password: passwordInput.value });
      setLoading(false);

      if (result.ok) {
        isReady = false;
        setLoginLinks(true);
        showState(stateSuccess);
        window.setTimeout(() => { if (goToLogin) goToLogin.focus({ preventScroll: true }); }, 60);
        return;
      }

      const data = result.data || {};
      if (data.code === 'INVALID_TOKEN' || (data.fields && data.fields.token)) {
        showInvalid(data.error || 'This reset link is invalid or has expired. Request a new one to continue.');
        return;
      }

      if (data.fields && data.fields.password) {
        UI.setFieldError(passwordInput, errorPassword, data.fields.password);
        passwordInput.focus({ preventScroll: true });
        passwordInput.select();
      }
      UI.showFormError(formError, data.error || 'We could not update your password. Please try again.');
    });
  }

  async function init() {
    if (yearEl) yearEl.textContent = String(new Date().getFullYear());

    if (!Auth || !UI) {
      if (stateLoading) stateLoading.hidden = true;
      if (stateInvalid) stateInvalid.hidden = false;
      if (invalidText) invalidText.textContent = 'Password reset is unavailable because the authentication scripts could not load. Refresh the page to try again.';
      return;
    }

    setLoginLinks(false);

    if (!token) {
      showInvalid('This reset link is missing its secure token. Request a new link to continue.');
      return;
    }

    bindForm();

    const result = await Auth.validateResetToken(token);
    if (!result.ok) {
      const message = result.status === 0
        ? 'We could not reach the server to verify this link. Check your connection and request a new link if needed.'
        : (result.data && result.data.error) || 'This reset link could not be verified. Request a new one to continue.';
      showInvalid(message);
      return;
    }

    if (!result.data || !result.data.valid) {
      showInvalid((result.data && result.data.error) || 'This reset link is invalid or has expired. Request a new one to continue.');
      return;
    }

    isReady = true;
    if (accountChip && accountEmail) {
      accountEmail.textContent = `Resetting password for ${result.data.email || 'your account'}`;
      accountChip.hidden = false;
    }
    showState(stateForm);
    window.setTimeout(() => passwordInput.focus({ preventScroll: true }), 60);
  }

  init();
})();
