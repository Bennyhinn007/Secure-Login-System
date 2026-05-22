# Secure Login System

A complete secure authentication demo built with Node.js, Express, SQLite, vanilla JavaScript, and security-focused middleware.

## Features

- User registration with strong password validation
- Secure login using bcrypt password verification
- SQLite database with parameterized queries
- Server-side session management with express-session
- Protected dashboard route
- Logout functionality
- Helmet security headers
- Rate limiting for login attempts
- Basic XSS-safe rendering in the frontend
- Optional TOTP 2FA with QR code provisioning

## Project Structure

```text
secure-login-system/
├── server.js
├── package.json
├── .env
├── database.db
├── routes/
│   └── auth.js
├── middleware/
│   └── authMiddleware.js
├── views/
│   ├── login.html
│   ├── register.html
│   └── dashboard.html
├── public/
│   ├── style.css
│   └── script.js
└── README.md
```

## Installation

1. Install Node.js 18+.
2. Install dependencies:

```bash
npm install
```

## Running the App

1. Copy the sample environment values in `.env` if needed.
2. Start the server:

```bash
node server.js
```

3. Open:

```text
http://localhost:3000
```

## Security Design

### Password hashing

Passwords are never stored in plain text. During registration, bcrypt hashes the password with a salt round value of at least 12 before it is inserted into SQLite.

### SQL injection defense

Every database read and write uses parameterized queries like `WHERE username = ? OR email = ?`. User input is passed separately from SQL syntax, which blocks SQL injection payloads.

### Session authentication

After a successful login, the server regenerates the session ID and stores a minimal user object in the session. The dashboard and `/api/me` routes check that session object on every request.

### Session protection

- HttpOnly cookies block JavaScript access to the session cookie
- SameSite=Lax reduces CSRF exposure for normal browsing
- Secure cookies are enabled when `NODE_ENV=production`
- Sessions expire automatically after the configured timeout

### Brute-force protection

The login route is rate-limited to 5 attempts per minute per IP address.

### XSS protection

The UI uses `textContent` for dynamic values instead of injecting HTML, and Helmet applies a restrictive Content Security Policy.

## Optional 2FA

During registration, users can enable TOTP-based two-factor authentication. The server generates a secret, renders a QR code with `qrcode`, and stores the secret in SQLite. During login, the OTP is verified with `speakeasy`.

## Notes

- This project is intended as a secure local demonstration.
- For production, use HTTPS, a persistent session store hardened for deployment, and a properly managed secret key.
