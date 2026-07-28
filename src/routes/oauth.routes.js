const express = require('express');
const router = express.Router();
const passport = require('../config/passport');
const { handleCallback, handleFailure } = require('../controllers/oauth.controller');

/**
 * GET /auth/google
 *
 * Initiates the Google OAuth2 consent flow.
 * Redirects the user's browser to Google's authorization endpoint.
 * Scopes requested: profile (name, photo) + email.
 */
router.get(
  '/google',
  passport.authenticate('google', {
    scope: ['profile', 'email'],
    prompt: 'select_account', // Always show the account picker (allows switching accounts)
  })
);

/**
 * GET /auth/callback
 *
 * Google redirects the browser here after the user grants or denies consent.
 *
 * On success  → passport runs the GoogleStrategy verify callback (upserts user in DB)
 *               → handleCallback issues JWT and redirects to the frontend
 * On failure  → handleFailure redirects to the frontend login page with an error param
 */
router.get(
  '/callback',
  passport.authenticate('google', {
    failureRedirect: '/auth/failure', // Handled by the route below
    session: true,                    // Session used only during this handshake
  }),
  handleCallback
);

/**
 * GET /auth/failure
 *
 * Internal redirect target when Google auth fails.
 * Redirects the browser to the frontend login page with an error code.
 */
router.get('/failure', handleFailure);

module.exports = router;
