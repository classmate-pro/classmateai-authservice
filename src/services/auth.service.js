const bcrypt = require('bcryptjs');
const { OAuth2Client } = require('google-auth-library');
const userService = require('./user.service');
const { generateAccessToken, generateRefreshToken, verifyRefreshToken } = require('../utils/jwt');

// Initialize Google OAuth2 Client
const googleClient = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

/**
 * Register a user manually with email and password
 */
const register = async ({ name, email, password }) => {
  // Check if user already exists
  const existingUser = await userService.findByEmailWithPassword(email);
  if (existingUser) {
    const error = new Error('Email is already registered');
    error.statusCode = 409;
    throw error;
  }

  // Hash password
  const salt = await bcrypt.genSalt(10);
  const passwordHash = await bcrypt.hash(password, salt);

  // Save to DB
  const user = await userService.createUserLocal({ name, email, passwordHash });
  await userService.updateLastLogin(user.id);

  // Generate tokens
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  return { user, accessToken, refreshToken };
};

/**
 * Login a user manually with email and password
 */
const login = async ({ email, password }) => {
  // Find user
  const user = await userService.findByEmailWithPassword(email);
  if (!user) {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    throw error;
  }

  // If user is Google user and has no password hash
  if (user.provider === 'google' && !user.password_hash) {
    const error = new Error('This account uses Google Sign-In. Please sign in with Google.');
    error.statusCode = 400;
    throw error;
  }

  // Compare passwords
  const isMatch = await bcrypt.compare(password, user.password_hash);
  if (!isMatch) {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    throw error;
  }

  // Update last login
  await userService.updateLastLogin(user.id);

  // Sanitize user object for returning
  const sanitizedUser = userService.sanitizeUser(user);

  // Generate tokens
  const accessToken = generateAccessToken(sanitizedUser);
  const refreshToken = generateRefreshToken(sanitizedUser);

  return { user: sanitizedUser, accessToken, refreshToken };
};

/**
 * Sign In / Log In using Google ID Token
 */
const googleLogin = async (idToken) => {
  if (!process.env.GOOGLE_CLIENT_ID) {
    const error = new Error('Google Client ID is not configured on the server');
    error.statusCode = 500;
    throw error;
  }

  let payload;
  try {
    const ticket = await googleClient.verifyIdToken({
      idToken,
      audience: process.env.GOOGLE_CLIENT_ID,
    });
    payload = ticket.getPayload();
  } catch (err) {
    const error = new Error('Invalid Google ID Token');
    error.statusCode = 401;
    throw error;
  }

  const { name, email, picture, sub } = payload;

  if (!email) {
    const error = new Error('Google account email is required');
    error.statusCode = 400;
    throw error;
  }

  // Create or link Google user
  const user = await userService.createOrLinkGoogleUser({ name, email, picture, sub });

  // Update last login
  await userService.updateLastLogin(user.id);

  // Generate tokens
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  return { user, accessToken, refreshToken };
};

/**
 * Refresh access and refresh tokens using a valid refresh token
 */
const refreshTokens = async (token) => {
  try {
    const decoded = verifyRefreshToken(token);
    
    // Find user
    const user = await userService.findById(decoded.id);
    if (!user) {
      const error = new Error('User not found');
      error.statusCode = 401;
      throw error;
    }

    // Generate new tokens
    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    return { user, accessToken, refreshToken };
  } catch (err) {
    const error = new Error('Invalid or expired refresh token');
    error.statusCode = 401;
    throw error;
  }
};

module.exports = {
  register,
  login,
  googleLogin,
  refreshTokens,
};
