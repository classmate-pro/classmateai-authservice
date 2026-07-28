const passport = require('passport');
const { Strategy: GoogleStrategy } = require('passport-google-oauth20');
const db = require('./db');

/**
 * Passport Google OAuth 2.0 Strategy
 *
 * Verify callback logic:
 *  1. Look up user by google `sub` (provider_id)  → found → return user
 *  2. Not found → look up by email
 *       a. Email match (local account) → link Google provider → return user
 *       b. No match at all → create brand-new Google user
 */
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: process.env.GOOGLE_REDIRECT_URI, // e.g. http://localhost:5001/auth/callback
      scope: ['profile', 'email'],
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        const googleId = profile.id; // Google `sub`
        const email =
          profile.emails && profile.emails[0]
            ? profile.emails[0].value
            : null;
        const fullName = profile.displayName || '';
        const picture =
          profile.photos && profile.photos[0]
            ? profile.photos[0].value
            : null;

        if (!email) {
          return done(new Error('Google account did not return an email address.'));
        }

        // ── 1. Find by provider_id (google sub) ──────────────────────────────
        const byProviderResult = await db.query(
          `SELECT * FROM users WHERE provider_id = $1 AND provider = 'google'`,
          [googleId]
        );

        if (byProviderResult.rows.length > 0) {
          // Update last_login_at and refresh profile picture
          await db.query(
            `UPDATE users
               SET last_login_at = CURRENT_TIMESTAMP,
                   profile_image = COALESCE(profile_image, $1),
                   updated_at    = CURRENT_TIMESTAMP
             WHERE id = $2`,
            [picture, byProviderResult.rows[0].id]
          );
          const { password_hash, ...safeUser } = byProviderResult.rows[0];
          return done(null, safeUser);
        }

        // ── 2. Find by email ─────────────────────────────────────────────────
        const byEmailResult = await db.query(
          'SELECT * FROM users WHERE email = $1',
          [email]
        );

        if (byEmailResult.rows.length > 0) {
          // Link Google provider to existing account
          const linked = await db.query(
            `UPDATE users
                SET provider          = 'google',
                    provider_id       = $1,
                    profile_image     = COALESCE(profile_image, $2),
                    is_email_verified = true,
                    last_login_at     = CURRENT_TIMESTAMP,
                    updated_at        = CURRENT_TIMESTAMP
              WHERE id = $3
          RETURNING *`,
            [googleId, picture, byEmailResult.rows[0].id]
          );
          const { password_hash, ...safeUser } = linked.rows[0];
          return done(null, safeUser);
        }

        // ── 3. Create new Google user ─────────────────────────────────────────
        const created = await db.query(
          `INSERT INTO users
              (full_name, email, profile_image, provider, provider_id, is_email_verified, last_login_at)
           VALUES ($1, $2, $3, 'google', $4, true, CURRENT_TIMESTAMP)
           RETURNING *`,
          [fullName, email, picture, googleId]
        );
        const { password_hash, ...safeUser } = created.rows[0];

        // Send a professional congratulations/welcome email asynchronously
        const { sendWelcomeEmail } = require('../services/email.service');
        sendWelcomeEmail(email, fullName).catch(err => {
          console.error('Failed to send welcome email in background for Google user:', err.message);
        });

        return done(null, safeUser);
      } catch (err) {
        return done(err);
      }
    }
  )
);

/**
 * Minimal serialization — only the user's DB id is stored in the
 * short-lived OAuth session. The session is destroyed immediately
 * after the callback issues a JWT.
 */
passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const result = await db.query(
      'SELECT * FROM users WHERE id = $1',
      [id]
    );
    if (!result.rows[0]) return done(null, false);
    const { password_hash, ...safeUser } = result.rows[0];
    done(null, safeUser);
  } catch (err) {
    done(err);
  }
});

module.exports = passport;
