# MediStore - Pharmacy Operations

A pharmacy inventory, box locator, GST billing and sales history web app with secure staff authentication, built with Node.js, Express, SQLite and vanilla HTML/CSS/JS.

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
data/medistore.sqlite      SQLite database (created on first run)
docs/                      Structure overview diagram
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
