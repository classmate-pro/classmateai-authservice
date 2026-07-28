const { generateAccessToken, generateRefreshToken } = require('../utils/jwt');

// FRONTEND_URL may be a comma-separated list (for CORS) — a redirect target
// can only point at one place, so use the first entry.
const getFrontendUrl = () =>
  (process.env.FRONTEND_URL || 'http://localhost:3000').split(',')[0].trim();

/**
 * OAuth Callback Handler
 *
 * Called after Passport successfully authenticates the user via Google.
 * req.user is populated by passport.deserializeUser (the sanitized DB record).
 *
 * Steps:
 *  1. Generate short-lived access token + long-lived refresh token
 *  2. Destroy the ephemeral OAuth session (we are JWT-based; session no longer needed)
 *  3. Redirect the browser to the frontend with tokens in the query string
 *     The frontend should extract the tokens immediately and remove them from the URL.
 */
const handleCallback = (req, res) => {
  try {
    const user = req.user;

    if (!user) {
      return res.redirect(
        `${getFrontendUrl()}/login?error=auth_failed`
      );
    }

    // Generate JWT pair
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    // Destroy the short-lived OAuth session
    req.session.destroy((err) => {
      if (err) {
        console.error('[OAuth] Session destroy error (non-fatal):', err.message);
      }
      // Clear the session cookie so the browser doesn't keep it
      res.clearCookie('connect.sid');

      const frontendURL = getFrontendUrl();
      const redirectURL = `${frontendURL}?token=${encodeURIComponent(accessToken)}&refreshToken=${encodeURIComponent(refreshToken)}`;

      return res.redirect(redirectURL);
    });
  } catch (err) {
    console.error('[OAuth] handleCallback error:', err.message);
    const frontendURL = getFrontendUrl();
    return res.redirect(`${frontendURL}/login?error=server_error`);
  }
};

/**
 * OAuth Failure Handler
 *
 * Called when Google authentication fails (e.g. user denied consent,
 * or passport strategy throws an error).
 */
const handleFailure = (req, res) => {
  const frontendURL = getFrontendUrl();
  return res.redirect(`${frontendURL}/login?error=google_auth_failed`);
};

module.exports = { handleCallback, handleFailure };
