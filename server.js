const path = require('path');
require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const sqlite3 = require('sqlite3').verbose();

const createAuthRouter = require('./routes/auth');
const { ensureAuthenticated, redirectIfAuthenticated } = require('./middleware/authMiddleware');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const sessionMaxAgeMinutes = Number(process.env.SESSION_MAX_AGE_MINUTES || 30);
const sessionMaxAgeMs = sessionMaxAgeMinutes * 60 * 1000;
const saltRounds = Math.max(10, Number(process.env.BCRYPT_SALT_ROUNDS || 12));
const twofaIssuer = process.env.TWOFA_ISSUER || 'Secure Login System';
const loginRateLimitWindowMs = Number(process.env.RATE_LIMIT_WINDOW_MS || 60000);
const loginRateLimitMax = Number(process.env.RATE_LIMIT_MAX || 5);
const sessionCookieName = 'secure_login.sid';
const dbPath = path.join(__dirname, 'database.db');

const db = new sqlite3.Database(dbPath);

function dbRun(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function runCallback(error) {
      if (error) {
        return reject(error);
      }

      return resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function dbGet(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (error, row) => {
      if (error) {
        return reject(error);
      }

      return resolve(row);
    });
  });
}

function dbAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (error, rows) => {
      if (error) {
        return reject(error);
      }

      return resolve(rows);
    });
  });
}

function getSessionExpiresAt(sessionData) {
  if (sessionData && sessionData.cookie && sessionData.cookie.expires) {
    return new Date(sessionData.cookie.expires).getTime();
  }

  if (sessionData && sessionData.cookie && sessionData.cookie.originalMaxAge) {
    return Date.now() + sessionData.cookie.originalMaxAge;
  }

  return Date.now() + sessionMaxAgeMs;
}

class SQLiteSessionStore extends session.Store {
  constructor(database) {
    super();
    this.database = database;
  }

  get(sid, callback) {
    this.database.get(
      'SELECT session_data, expires_at FROM sessions WHERE sid = ?',
      [sid],
      (error, row) => {
        if (error) {
          return callback(error);
        }

        if (!row) {
          return callback(null, null);
        }

        if (row.expires_at <= Date.now()) {
          this.destroy(sid, () => callback(null, null));
          return undefined;
        }

        try {
          const sessionData = JSON.parse(row.session_data);
          return callback(null, sessionData);
        } catch (parseError) {
          return callback(parseError);
        }
      }
    );
  }

  set(sid, sessionData, callback) {
    const expiresAt = getSessionExpiresAt(sessionData);
    const payload = JSON.stringify(sessionData);

    this.database.run(
      `INSERT INTO sessions (sid, session_data, expires_at)
       VALUES (?, ?, ?)
       ON CONFLICT(sid) DO UPDATE SET session_data = excluded.session_data, expires_at = excluded.expires_at`,
      [sid, payload, expiresAt],
      (error) => {
        if (error) {
          return callback && callback(error);
        }

        return callback && callback(null);
      }
    );
  }

  destroy(sid, callback) {
    this.database.run('DELETE FROM sessions WHERE sid = ?', [sid], (error) => {
      if (error) {
        return callback && callback(error);
      }

      return callback && callback(null);
    });
  }

  touch(sid, sessionData, callback) {
    const expiresAt = getSessionExpiresAt(sessionData);
    const payload = JSON.stringify(sessionData);

    this.database.run(
      'UPDATE sessions SET session_data = ?, expires_at = ? WHERE sid = ?',
      [payload, expiresAt, sid],
      (error) => {
        if (error) {
          return callback && callback(error);
        }

        return callback && callback(null);
      }
    );
  }
}

async function initializeDatabase() {
  await dbRun(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      twofa_secret TEXT,
      twofa_enabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await dbRun(`
    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      session_data TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    )
  `);

  await dbRun('CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at)');
}

async function start() {
  await initializeDatabase();

  const store = new SQLiteSessionStore(db);

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: true,
        directives: {
          defaultSrc: ["'self'"],
          baseUri: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          imgSrc: ["'self'", 'data:'],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          connectSrc: ["'self'"],
          formAction: ["'self'"]
        }
      },
      crossOriginEmbedderPolicy: false
    })
  );

  app.use(express.json({ limit: '16kb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(express.static(path.join(__dirname, 'public')));

  app.use(
    session({
      name: sessionCookieName,
      secret: process.env.SESSION_SECRET || 'replace-this-session-secret',
      store,
      resave: false,
      saveUninitialized: false,
      rolling: true,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: isProduction,
        maxAge: sessionMaxAgeMs
      }
    })
  );

  const loginRateLimiter = rateLimit({
    windowMs: loginRateLimitWindowMs,
    max: loginRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      message: 'Too many login attempts. Please try again in a minute.'
    }
  });

  app.use(
    '/auth',
    createAuthRouter({
      dbGet,
      dbRun,
      saltRounds,
      twofaIssuer,
      loginRateLimiter
    })
  );

  app.get('/', (req, res) => {
    if (req.session && req.session.user) {
      return res.redirect('/dashboard');
    }

    return res.redirect('/login');
  });

  app.get('/login', redirectIfAuthenticated, (req, res) => {
    return res.sendFile(path.join(__dirname, 'views', 'login.html'));
  });

  app.get('/register', redirectIfAuthenticated, (req, res) => {
    return res.sendFile(path.join(__dirname, 'views', 'register.html'));
  });

  app.get('/dashboard', ensureAuthenticated, (req, res) => {
    return res.sendFile(path.join(__dirname, 'views', 'dashboard.html'));
  });

  app.get('/api/me', ensureAuthenticated, (req, res) => {
    return res.json({
      success: true,
      user: req.session.user,
      session: {
        id: req.sessionID,
        expires: req.session.cookie.expires,
        maxAge: req.session.cookie.maxAge,
        authenticatedAt: req.session.authenticatedAt || null
      }
    });
  });

  app.use((req, res) => {
    if (req.accepts('html')) {
      return res.redirect('/login');
    }

    return res.status(404).json({
      success: false,
      message: 'Route not found.'
    });
  });

  app.use((error, req, res, next) => {
    console.error(error);

    if (res.headersSent) {
      return next(error);
    }

    return res.status(500).json({
      success: false,
      message: 'Internal server error.'
    });
  });

  app.listen(PORT, () => {
    console.log(`Secure Login System running on http://localhost:${PORT}`);
  });
}

start().catch((error) => {
  console.error('Failed to start server:', error);
  process.exit(1);
});
