/* ==========================================================================
   MediStore — Sign-in page behaviour
   Email + password sign-in, remember me, previous-account switcher, inline
   validation, loading state, notices and safe redirect back to the app.
   ========================================================================== */
(function () {
  'use strict';

  const Auth = window.MediStoreAuth;
  const UI = window.AuthUI;
  const $ = (selector, root = document) => root.querySelector(selector);

  const form = $('#login-form');
  if (!form) return;

  const emailInput = $('#login-email');
  const passwordInput = $('#login-password');
  const rememberInput = $('#remember-me');
  const errorEmail = $('#error-email');
  const errorPassword = $('#error-password');
  const formError = $('#login-form-error');
  const submitBtn = $('#login-submit');
  const toggleBtn = $('#toggle-password-btn');
  const forgotBtn = $('#forgot-password-btn');
  const noticeEl = $('#login-notice');
  const knownSection = $('#known-accounts');
  const knownList = $('#known-accounts-list');
  const signupLink = $('[data-signup-link]');
  const yearEl = $('#login-year');

  const params = new URLSearchParams(window.location.search);
  const nextPath = Auth ? Auth.getNextFromQuery() : '/';
  const nextParam = Auth && nextPath !== Auth.homePath() ? nextPath : '';

  let accounts = [];
  let selectedEmail = '';
  let isSubmitting = false;

  /* ----- Helpers ----- */
  function setFieldError(input, errorEl, message) {
    if (UI) UI.setFieldError(input, errorEl, message);
    else {
      if (errorEl) { errorEl.textContent = message; errorEl.hidden = false; }
      if (input) input.setAttribute('aria-invalid', 'true');
    }
  }

  function clearFieldError(input, errorEl) {
    if (UI) UI.clearFieldError(input, errorEl);
    else {
      if (input) input.removeAttribute('aria-invalid');
      if (errorEl) { errorEl.hidden = true; errorEl.textContent = ''; }
    }
  }

  function showNotice(type, message) {
    if (UI) UI.showNotice(noticeEl, type, message);
  }

  function hideNotice() {
    if (UI) UI.hideNotice(noticeEl);
  }

  function showFormError(message) {
    if (UI) UI.showFormError(formError, message);
    else {
      const textEl = $('#login-form-error-text');
      if (textEl) textEl.textContent = message;
      if (formError) formError.hidden = false;
    }
  }

  function clearFormError() {
    if (UI) UI.hideFormError(formError);
    else if (formError) formError.hidden = true;
  }

  function clearAllErrors() {
    clearFieldError(emailInput, errorEmail);
    clearFieldError(passwordInput, errorPassword);
    clearFormError();
  }

  function setLoading(loading) {
    isSubmitting = loading;
    if (UI) UI.setButtonLoading(submitBtn, loading, 'Signing you in\u2026');
    else {
      submitBtn.disabled = loading;
      submitBtn.classList.toggle('is-loading', loading);
    }

    emailInput.readOnly = loading;
    passwordInput.readOnly = loading;
    rememberInput.disabled = loading;
    toggleBtn.disabled = loading;
    forgotBtn.disabled = loading;
    form.setAttribute('aria-busy', loading ? 'true' : 'false');
    if (knownSection) {
      knownSection.querySelectorAll('button').forEach((button) => { button.disabled = loading; });
    }
  }

  /* ----- Previous accounts / account switcher ----- */
  function renderKnownAccounts() {
    if (!knownSection || !knownList) return;
    accounts = Auth ? Auth.getKnownAccounts() : [];
    knownSection.hidden = accounts.length === 0;
    if (!accounts.length) {
      knownList.innerHTML = '';
      return;
    }

    knownList.innerHTML = accounts.map((account) => {
      const selected = account.email === selectedEmail;
      const name = UI.escapeHTML(account.name);
      const email = UI.escapeHTML(account.email);
      const initials = UI.escapeHTML(account.initials);
      const lastSeen = UI.escapeHTML(Auth.formatLastSignIn(account.lastSignInAt));
      return `
        <div class="known-account-row${selected ? ' is-selected' : ''}" role="listitem">
          <button type="button" class="known-account" data-account-select="${email}" aria-pressed="${selected ? 'true' : 'false'}" title="Sign in as ${name}">
            <span class="known-account-avatar" aria-hidden="true">${initials}</span>
            <span class="known-account-info">
              <span class="known-account-name">${name}</span>
              <span class="known-account-email">${email}</span>
            </span>
            <span class="known-account-meta">
              <span class="known-account-time">${lastSeen}</span>
              <span class="known-account-check" aria-hidden="true"><svg class="icon"><use href="#i-check"></use></svg></span>
            </span>
          </button>
          <button type="button" class="known-account-remove" data-account-remove="${email}" aria-label="Remove ${name}, ${email}, from this device" title="Remove account">
            <svg class="icon" aria-hidden="true"><use href="#i-x"></use></svg>
          </button>
        </div>`;
    }).join('');
  }

  function syncSelectionFromEmail() {
    const email = emailInput.value.trim().toLowerCase();
    const nextSelection = accounts.some((account) => account.email === email) ? email : '';
    if (nextSelection === selectedEmail) return;
    selectedEmail = nextSelection;
    if (!knownList) return;
    knownList.querySelectorAll('.known-account-row').forEach((row) => {
      const button = row.querySelector('[data-account-select]');
      const isSelected = Boolean(button && button.dataset.accountSelect === selectedEmail);
      row.classList.toggle('is-selected', isSelected);
      if (button) button.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
    });
  }

  function selectAccount(email) {
    const account = accounts.find((item) => item.email === email);
    if (!account) return;
    selectedEmail = account.email;
    emailInput.value = account.email;
    clearAllErrors();
    renderKnownAccounts();
    passwordInput.focus({ preventScroll: true });
  }

  function removeAccount(email) {
    const account = accounts.find((item) => item.email === email);
    accounts = Auth.removeKnownAccount(email);
    if (selectedEmail === email) selectedEmail = '';
    if (emailInput.value.trim().toLowerCase() === email) {
      emailInput.value = '';
      clearFieldError(emailInput, errorEmail);
    }
    renderKnownAccounts();
    showNotice('info', `${account && account.name ? account.name : 'Account'} was removed from this device.`);
    if (!accounts.length) emailInput.focus({ preventScroll: true });
  }

  /* ----- Notices for page transitions ----- */
  function showPageNotices() {
    const loggedOut = params.get('loggedOut') === '1';
    const reason = params.get('reason');
    const resetDone = params.get('reset') === '1';

    if (loggedOut) {
      showNotice('success', 'You have been signed out securely. Your records are still saved on this device.');
    } else if (reason === 'expired' || reason === 'session') {
      showNotice('info', 'Your session has ended. Sign in again to continue.');
    } else if (resetDone) {
      showNotice('success', 'Password updated. Sign in with your new password.');
    }
  }

  /* ----- Validation ----- */
  function validate() {
    let firstInvalid = null;
    const email = emailInput.value.trim();

    if (!email) {
      setFieldError(emailInput, errorEmail, 'Enter your email address.');
      firstInvalid = emailInput;
    } else if (!UI.isValidEmail(email)) {
      setFieldError(emailInput, errorEmail, 'Enter a valid email address, like you@example.com.');
      firstInvalid = emailInput;
    } else {
      clearFieldError(emailInput, errorEmail);
    }

    if (!passwordInput.value) {
      setFieldError(passwordInput, errorPassword, 'Enter your password.');
      if (!firstInvalid) firstInvalid = passwordInput;
    } else if (passwordInput.value.length > 128) {
      setFieldError(passwordInput, errorPassword, 'Password must be 128 characters or fewer.');
      if (!firstInvalid) firstInvalid = passwordInput;
    } else {
      clearFieldError(passwordInput, errorPassword);
    }

    if (firstInvalid) {
      firstInvalid.focus({ preventScroll: true });
      return false;
    }
    return true;
  }

  function applyServerFields(fields) {
    if (!fields || typeof fields !== 'object') return false;
    let matched = false;
    if (fields.email) {
      setFieldError(emailInput, errorEmail, fields.email);
      matched = true;
    }
    if (fields.password) {
      setFieldError(passwordInput, errorPassword, fields.password);
      matched = true;
    }
    return matched;
  }

  /* ----- Init ----- */
  function init() {
    if (yearEl) yearEl.textContent = String(new Date().getFullYear());

    if (!Auth || !UI) {
      showFormError('Sign-in is unavailable because the authentication scripts could not load. Refresh the page to try again.');
      submitBtn.disabled = true;
      return;
    }

    // Links carry the original destination along so sign-up / reset flows keep it.
    if (signupLink) {
      signupLink.href = Auth.withQuery('signup.html', {
        next: nextParam,
        email: params.get('email') || ''
      });
    }

    UI.setFooterYear(yearEl);
    showPageNotices();

    const presetEmail = (params.get('email') || '').trim().toLowerCase();
    if (presetEmail) {
      emailInput.value = presetEmail;
      selectedEmail = presetEmail;
    }
    renderKnownAccounts();
    syncSelectionFromEmail();
    // The preset email might use different casing than the saved preview.
    if (presetEmail) {
      const match = accounts.find((account) => account.email === presetEmail);
      if (match) {
        selectedEmail = match.email;
        renderKnownAccounts();
      }
    }

    UI.bindPasswordToggle(toggleBtn, passwordInput);

    window.setTimeout(() => {
      if (emailInput.value.trim()) passwordInput.focus({ preventScroll: true });
      else emailInput.focus({ preventScroll: true });
    }, 80);

    /* ----- Clear errors while typing ----- */
    emailInput.addEventListener('input', () => {
      clearFieldError(emailInput, errorEmail);
      clearFormError();
      syncSelectionFromEmail();
    });

    passwordInput.addEventListener('input', () => {
      clearFieldError(passwordInput, errorPassword);
      clearFormError();
    });

    /* ----- Previous accounts: select / remove (delegated) ----- */
    if (knownList) {
      knownList.addEventListener('click', (event) => {
        if (isSubmitting) return;
        const removeBtn = event.target.closest('[data-account-remove]');
        if (removeBtn) {
          removeAccount(removeBtn.dataset.accountRemove);
          return;
        }
        const selectBtn = event.target.closest('[data-account-select]');
        if (selectBtn) selectAccount(selectBtn.dataset.accountSelect);
      });
    }

    /* ----- Forgot password ----- */
    forgotBtn.addEventListener('click', () => {
      if (isSubmitting) return;
      const email = emailInput.value.trim();
      window.location.href = Auth.withQuery('forgot-password.html', {
        email: UI.isValidEmail(email) ? email : '',
        next: nextParam
      });
    });

    /* ----- Submit ----- */
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (isSubmitting) return;

      clearFormError();
      hideNotice();
      if (!validate()) return;

      setLoading(true);
      const email = emailInput.value.trim().toLowerCase();
      const result = await Auth.login({
        email,
        password: passwordInput.value,
        remember: rememberInput.checked,
        next: nextPath
      });

      if (result.ok && result.data && result.data.user) {
        Auth.upsertKnownAccount(result.data.user, result.data.user.lastLoginAt || new Date().toISOString());
        const destination = Auth.sanitizeNext(result.data.next || nextPath);
        window.location.replace(destination);
        return;
      }

      setLoading(false);
      const fields = result.data && result.data.fields;
      const applied = applyServerFields(fields);
      const message = (result.data && result.data.error) || 'We could not sign you in. Please try again.';
      showFormError(message);

      if (result.status === 401) {
        emailInput.setAttribute('aria-invalid', 'true');
        passwordInput.setAttribute('aria-invalid', 'true');
        passwordInput.focus({ preventScroll: true });
        passwordInput.select();
      } else if (applied) {
        const firstInvalid = emailInput.getAttribute('aria-invalid') === 'true' ? emailInput : passwordInput;
        firstInvalid.focus({ preventScroll: true });
      }
    });
  }

  init();
})();
