const express = require('express');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const { body, validationResult } = require('express-validator');

function createAuthRouter({ dbGet, dbRun, saltRounds, twofaIssuer, loginRateLimiter }) {
  const router = express.Router();

  const registrationValidation = [
    body('username')
      .trim()
      .isLength({ min: 3, max: 32 })
      .withMessage('Username must be between 3 and 32 characters.')
      .matches(/^[a-zA-Z0-9_.-]+$/)
      .withMessage('Username can only contain letters, numbers, underscores, hyphens, and dots.'),
    body('email')
      .trim()
      .isEmail()
      .withMessage('Enter a valid email address.')
      .normalizeEmail(),
    body('password')
      .isStrongPassword({
        minLength: 12,
        minLowercase: 1,
        minUppercase: 1,
        minNumbers: 1,
        minSymbols: 1
      })
      .withMessage('Password must be at least 12 characters and include uppercase, lowercase, number, and symbol.'),
    body('enable2fa').optional().isBoolean().withMessage('Invalid 2FA flag.')
  ];

  const loginValidation = [
    body('identifier')
      .trim()
      .notEmpty()
      .withMessage('Username or email is required.'),
    body('password')
      .notEmpty()
      .withMessage('Password is required.'),
    body('otp')
      .optional({ checkFalsy: true })
      .isLength({ min: 6, max: 8 })
      .withMessage('OTP must be 6 to 8 digits.')
      .isNumeric()
      .withMessage('OTP must contain only numbers.')
  ];

  router.post('/register', registrationValidation, async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          message: 'Validation failed.',
          errors: errors.array().map((error) => error.msg)
        });
      }

      const username = req.body.username.trim().toLowerCase();
      const email = req.body.email.trim().toLowerCase();
      const password = req.body.password;
      const enable2fa = req.body.enable2fa === true || req.body.enable2fa === 'true' || req.body.enable2fa === 'on';

      const existingUser = await dbGet(
        'SELECT id FROM users WHERE username = ? OR email = ?',
        [username, email]
      );

      if (existingUser) {
        return res.status(409).json({
          success: false,
          message: 'Username or email already exists.'
        });
      }

      // Password hashing happens here. Bcrypt adds a salted hash so the database never stores plain-text passwords.
      const passwordHash = await bcrypt.hash(password, saltRounds);

      let twofaSecret = null;
      let twofaEnabled = 0;
      let qrCodeDataUrl = null;
      let otpauthUrl = null;

      if (enable2fa) {
        const secret = speakeasy.generateSecret({
          name: `${twofaIssuer} (${username})`,
          issuer: twofaIssuer
        });

        twofaSecret = secret.base32;
        twofaEnabled = 1;
        otpauthUrl = secret.otpauth_url;
        qrCodeDataUrl = await qrcode.toDataURL(secret.otpauth_url);
      }

      await dbRun(
        'INSERT INTO users (username, email, password_hash, twofa_secret, twofa_enabled) VALUES (?, ?, ?, ?, ?)',
        [username, email, passwordHash, twofaSecret, twofaEnabled]
      );

      return res.status(201).json({
        success: true,
        message: enable2fa
          ? 'Registration successful. Scan the QR code to finish enabling 2FA.'
          : 'Registration successful. You can now log in.',
        twofaSetup: enable2fa
          ? {
              enabled: true,
              qrCodeDataUrl,
              otpauthUrl,
              secret: twofaSecret
            }
          : null
      });
    } catch (error) {
      return next(error);
    }
  });

  router.post('/login', loginRateLimiter, loginValidation, async (req, res, next) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          message: 'Validation failed.',
          errors: errors.array().map((error) => error.msg)
        });
      }

      const identifier = req.body.identifier.trim().toLowerCase();
      const password = req.body.password;
      const otp = (req.body.otp || '').trim();

      // Parameterized queries prevent SQL injection by keeping user input separate from SQL syntax.
      const user = await dbGet(
        'SELECT id, username, email, password_hash, twofa_secret, twofa_enabled FROM users WHERE username = ? OR email = ?',
        [identifier, identifier]
      );

      if (!user) {
        return res.status(401).json({
          success: false,
          message: 'Invalid credentials.'
        });
      }

      const passwordMatches = await bcrypt.compare(password, user.password_hash);
      if (!passwordMatches) {
        return res.status(401).json({
          success: false,
          message: 'Invalid credentials.'
        });
      }

      if (user.twofa_enabled) {
        if (!otp) {
          return res.status(401).json({
            success: false,
            message: 'Two-factor code is required for this account.',
            twofaRequired: true
          });
        }

        const otpValid = speakeasy.totp.verify({
          secret: user.twofa_secret,
          encoding: 'base32',
          token: otp,
          window: 1
        });

        if (!otpValid) {
          return res.status(401).json({
            success: false,
            message: 'Invalid two-factor code.'
          });
        }
      }

      // Regenerating the session ID on login helps prevent session fixation.
      req.session.regenerate((regenError) => {
        if (regenError) {
          return next(regenError);
        }

        req.session.user = {
          id: user.id,
          username: user.username,
          email: user.email,
          twofaEnabled: Boolean(user.twofa_enabled)
        };
        req.session.authenticatedAt = new Date().toISOString();

        req.session.save((saveError) => {
          if (saveError) {
            return next(saveError);
          }

          return res.json({
            success: true,
            message: 'Login successful.',
            redirectTo: '/dashboard'
          });
        });
      });
    } catch (error) {
      return next(error);
    }
  });

  router.post('/logout', (req, res, next) => {
    try {
      if (!req.session) {
        return res.json({
          success: true,
          message: 'Logged out successfully.'
        });
      }

      req.session.destroy((error) => {
        if (error) {
          return next(error);
        }

        res.clearCookie('secure_login.sid');
        return res.json({
          success: true,
          message: 'Logged out successfully.'
        });
      });
    } catch (error) {
      return next(error);
    }
  });

  return router;
}

module.exports = createAuthRouter;
