/* ==========================================================================
   MediStore — Forgot password page behaviour
   Requests a single-use reset link. In local development the API returns the
   link so the flow can be completed without an email provider; production
   responses never include it.
   ========================================================================== */
(function () {
  'use strict';

  const Auth = window.MediStoreAuth;
  const UI = window.AuthUI;
  const $ = (selector, root = document) => root.querySelector(selector);

  const form = $('#forgot-form');
  if (!form) return;

  const emailInput = $('#forgot-email');
  const errorEmail = $('#error-email');
  const formError = $('#forgot-form-error');
  const submitBtn = $('#forgot-submit');
  const noticeEl = $('#forgot-notice');
  const devCard = $('#dev-reset-card');
  const devResetLink = $('#dev-reset-link');
  const devResetText = $('#dev-reset-text');
  const backLink = $('[data-back-link]');
  const signupLink = $('[data-signup-link]');
  const yearEl = $('#forgot-year');

  const nextPath = Auth ? Auth.getNextFromQuery() : '/';
  const nextParam = Auth && nextPath !== Auth.homePath() ? nextPath : '';
  const params = new URLSearchParams(window.location.search);
  let isSubmitting = false;

  function setLoading(loading) {
    isSubmitting = loading;
    UI.setButtonLoading(submitBtn, loading, 'Sending reset link\u2026');
    emailInput.readOnly = loading;
    form.setAttribute('aria-busy', loading ? 'true' : 'false');
  }

  function validate() {
    const email = emailInput.value.trim();
    if (!email) {
      UI.setFieldError(emailInput, errorEmail, 'Enter your email address.');
      emailInput.focus({ preventScroll: true });
      return false;
    }
    if (!UI.isValidEmail(email)) {
      UI.setFieldError(emailInput, errorEmail, 'Enter a valid email address, like you@example.com.');
      emailInput.focus({ preventScroll: true });
      return false;
    }
    UI.clearFieldError(emailInput, errorEmail);
    return true;
  }

  function init() {
    if (yearEl) yearEl.textContent = String(new Date().getFullYear());

    if (!Auth || !UI) {
      const textEl = $('#forgot-form-error-text');
      if (textEl) textEl.textContent = 'Password recovery is unavailable because the authentication scripts could not load. Refresh the page to try again.';
      if (formError) formError.hidden = false;
      submitBtn.disabled = true;
      return;
    }

    const presetEmail = (params.get('email') || '').trim();
    if (presetEmail) emailInput.value = presetEmail;

    if (backLink) backLink.href = Auth.withQuery('login.html', { email: presetEmail, next: nextParam });
    if (signupLink) signupLink.href = Auth.withQuery('signup.html', { email: presetEmail, next: nextParam });

    window.setTimeout(() => {
      if (emailInput.value.trim()) submitBtn.focus({ preventScroll: true });
      else emailInput.focus({ preventScroll: true });
    }, 80);

    emailInput.addEventListener('input', () => {
      UI.clearFieldError(emailInput, errorEmail);
      UI.hideFormError(formError);
      UI.hideNotice(noticeEl);
      if (devCard) devCard.hidden = true;
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (isSubmitting) return;

      UI.hideFormError(formError);
      UI.hideNotice(noticeEl);
      if (devCard) devCard.hidden = true;
      if (!validate()) return;

      setLoading(true);
      const result = await Auth.forgotPassword(emailInput.value.trim().toLowerCase());
      setLoading(false);

      if (!result.ok) {
        const data = result.data || {};
        if (data.fields && data.fields.email) {
          UI.setFieldError(emailInput, errorEmail, data.fields.email);
          emailInput.focus({ preventScroll: true });
        }
        UI.showFormError(formError, data.error || 'We could not request a reset link. Please try again.');
        return;
      }

      const data = result.data || {};
      UI.showNotice(noticeEl, 'success', data.message || 'If an account exists for that email, a password reset link has been sent.');

      if (data.devResetUrl && devCard && devResetLink) {
        let href = data.devResetUrl;
        if (nextParam) {
          href += `${href.includes('?') ? '&' : '?'}next=${encodeURIComponent(nextParam)}`;
        }
        devResetLink.href = href;
        if (devResetText) {
          devResetText.textContent = data.devNotice || 'Email delivery is not configured locally, so use this single-use link to finish resetting your password. It expires in 30 minutes.';
        }
        devCard.hidden = false;
        devResetLink.focus({ preventScroll: true });
      } else {
        // The form stays available so the user can try another address or resend.
        submitBtn.focus({ preventScroll: true });
      }
    });
  }

  init();
})();
