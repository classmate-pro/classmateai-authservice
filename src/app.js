const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const session = require('express-session');

// Passport configuration (must be required AFTER dotenv is loaded in server.js)
const passport = require('./config/passport');

// Route modules
const authRoutes = require('./routes/auth.routes');
const oauthRoutes = require('./routes/oauth.routes');
const adminRoutes = require('./routes/admin.routes');
const errorHandler = require('./middlewares/error.middleware');

const app = express();

// ─── CORS ──────────────────────────────────────────────────────────────────────
// Allow the frontend origin and pass cookies/credentials across origins
const allowedOrigins = [
  process.env.FRONTEND_URL || 'http://localhost:3000',
  'http://localhost:3000',
  'http://localhost:3001',
];

app.use(
  cors({
    origin: (origin, callback) => {
      // Allow requests with no origin (e.g. curl, mobile apps, server-to-server)
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(new Error(`CORS: Origin '${origin}' is not allowed`));
      }
    },
    credentials: true, // Allow cookies / Authorization headers
  })
);

// ─── Body parsers & cookie parser ─────────────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// ─── Session (ephemeral — only used during the OAuth handshake) ───────────────
// The session is created when /auth/google is hit, carries state through
// Google's redirect, and is IMMEDIATELY destroyed in the callback controller
// once a JWT has been issued. No session data persists beyond the handshake.
app.use(
  session({
    secret: process.env.SESSION_SECRET || 'classmate_oauth_session_secret',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production', // HTTPS only in production
      sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
      maxAge: 10 * 60 * 1000, // 10 minutes — long enough for the OAuth round-trip
    },
  })
);

// ─── Passport ─────────────────────────────────────────────────────────────────
app.use(passport.initialize());
app.use(passport.session());

// ─── Routes ───────────────────────────────────────────────────────────────────
// Existing ID-Token-based Google auth + register/login/refresh endpoints
app.use('/api/auth', authRoutes);

// New: Passport redirect-based Google OAuth flow
// GET /auth/google        → start OAuth consent
// GET /auth/callback      → receive code, upsert user, issue JWT, redirect
// GET /auth/failure       → redirect to frontend with error
app.use('/auth', oauthRoutes);

// Super admin dashboard API — role-gated inside admin.routes.js
app.use('/api/admin', adminRoutes);

// ─── Health check ─────────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok', service: 'auth-service', timestamp: new Date().toISOString() });
});

// ─── Global error handler ─────────────────────────────────────────────────────
app.use(errorHandler);

module.exports = app;
