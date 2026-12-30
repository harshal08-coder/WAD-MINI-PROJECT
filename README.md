# MediStore - Pharmacy Operations

A pharmacy inventory, box locator, GST billing and sales history web app with secure staff authentication, built with Node.js, Express, SQLite and vanilla HTML/CSS/JS.

**Live demo (GitHub Pages):** https://harshal08-coder.github.io/WAD-MINI-PROJECT/

> GitHub Pages can only host static files, so the live demo is a browser-only build: sign-in is emulated in the browser and accounts/records stay in that browser's storage. The full Node/Express + SQLite version runs locally with `npm start` and keeps authentication on the server.

## Features

- **Authentication:** sign up, login, remember me, forgot/reset password, saved previous-account previews and logout.
- **Dashboard:** stock KPIs, low-stock and expiry alerts, today's sales.
- **Inventory & Box Locator:** search by medicine, salt, category or shelf box; add, edit, restock and delete medicines.
- **Billing / POS:** cart, customer details, discount, GST, stock deduction, receipt preview and print.
- **Sales History:** invoice search, saved bills, view and reprint.
- **Security:** scrypt password hashing, HttpOnly session cookies, server-protected workspace route, rate limiting, Origin checks and security headers.

## Tech Stack

- Node.js 22.5+ (uses the built-in `node:sqlite` module)
- Express 5 and `cookie-parser`
- Vanilla HTML, CSS and JavaScript (no build step)

## Run Locally

```bash
npm install
npm start
```

Open `http://127.0.0.1:3000`. No demo account is seeded: click **Create an account** on the login page to register the first user.

For auto-restart during development:

```bash
npm run dev
```

## Publish the Demo (GitHub Pages)

The `docs/` folder is the static demo site served by GitHub Pages from the `main` branch. Regenerate it after changing files in `public/` or `views/`:

```bash
npm run build:pages
git add docs
git commit -m "Update GitHub Pages demo"
git push
```

The build copies the frontend into `docs/`, injects `scripts/pages/demo-shim.js` and adds `.nojekyll`. The shim answers `/api/auth/*` requests in the browser (Web Crypto password hashing + browser storage) because GitHub Pages cannot run `server.js`. Use `npm start` for the real server-backed version.

## Project Structure

```text
server.js                  Express server, auth API and page protection
views/index.html           Protected pharmacy workspace markup
public/login.html|js       Sign-in page and behaviour
public/signup.html|js      Create-account page and behaviour
public/forgot-password.*   Password reset request page
public/reset.*             Password reset page
public/auth-client.js      Auth API wrapper, saved accounts, cross-tab events
public/auth-ui.js          Shared form validation, toggles and strength meter
public/script.js           Dashboard, inventory, billing and history logic
public/style.css           MediStore design system and auth styles
scripts/build-pages.mjs    Generates the static GitHub Pages demo in docs/
scripts/pages/demo-shim.js Browser-only auth emulation used by the Pages demo
docs/                      Generated GitHub Pages demo site + structure diagram
data/medistore.sqlite      SQLite database (created on first run)
```

## Data Storage

- **Accounts, sessions and reset tokens** are stored in SQLite at `data/medistore.sqlite`.
- **Medicines and invoices** are stored in the browser's `localStorage`, so pharmacy records remain on the device.
- Passwords are stored as salted scrypt hashes. Session and reset tokens are stored only as SHA-256 hashes.
- Session cookie: `medistore_session` (HttpOnly, SameSite=Lax, 12 hours, or 30 days with "Remember me").

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Server port |
| `HOST` | `127.0.0.1` | Server host |
| `NODE_ENV` | `development` | Set to `production` for production behaviour |
| `DATABASE_PATH` | `data/medistore.sqlite` | SQLite database file |
| `COOKIE_SECURE` | `true` in production | Force `Secure` cookie flag |
| `EXPOSE_DEV_RESET_LINK` | `true` outside production | Return the reset link in the forgot-password response for local testing |
| `TRUST_PROXY` | `false` | Trust `X-Forwarded-*` headers behind a reverse proxy |
