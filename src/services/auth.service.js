const bcrypt = require('bcryptjs');
const { OAuth2Client } = require('google-auth-library');
const userService = require('./user.service');
const { generateAccessToken, generateRefreshToken, verifyRefreshToken } = require('../utils/jwt');
const { sendWelcomeEmail, sendOtpEmail } = require('./email.service');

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

  // Send a professional congratulations/welcome email asynchronously
  sendWelcomeEmail(email, name).catch(err => {
    console.error('Failed to send welcome email in background:', err.message);
  });

  // Generate tokens
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  return { user, accessToken, refreshToken };
};

/**
 * Initiate manual login by verifying credentials and sending a 6-digit OTP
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

  // Generate 6-digit OTP
  const otpCode = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes from now

  // Save OTP in DB
  await userService.updateOtp(user.id, otpCode, expiresAt);

  // Send OTP email
  await sendOtpEmail(email, otpCode);

  return {
    otpRequired: true,
    email: user.email,
    userId: user.id,
    message: 'Verification code has been sent to your email.'
  };
};

/**
 * Initiate super-admin login: same email/password + OTP flow as `login`,
 * but rejects any account that isn't role === 'super_admin' up front.
 */
const adminLogin = async ({ email, password }) => {
  const user = await userService.findByEmailWithPassword(email);
  if (!user || user.role !== 'super_admin') {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    throw error;
  }

  if (!user.is_active) {
    const error = new Error('This account has been disabled');
    error.statusCode = 403;
    throw error;
  }

  if (!user.password_hash) {
    const error = new Error('This account has no password set');
    error.statusCode = 400;
    throw error;
  }

  const isMatch = await bcrypt.compare(password, user.password_hash);
  if (!isMatch) {
    const error = new Error('Invalid email or password');
    error.statusCode = 401;
    throw error;
  }

  // Generate 6-digit OTP (same table + email flow used by `verifyOtp`)
  const otpCode = Math.floor(100000 + Math.random() * 900000).toString();
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes from now

  await userService.updateOtp(user.id, otpCode, expiresAt);
  await sendOtpEmail(email, otpCode);

  return {
    otpRequired: true,
    email: user.email,
    userId: user.id,
    message: 'Verification code has been sent to your email.'
  };
};

/**
 * Verify OTP and return tokens
 */
const verifyOtp = async ({ email, otpCode }) => {
  const user = await userService.findByEmailWithPassword(email);
  if (!user) {
    const error = new Error('User not found');
    error.statusCode = 404;
    throw error;
  }

  if (!user.otp_code || !user.otp_expires_at) {
    const error = new Error('No verification code has been requested');
    error.statusCode = 400;
    throw error;
  }

  // Check expiration
  if (new Date() > new Date(user.otp_expires_at)) {
    const error = new Error('Verification code has expired');
    error.statusCode = 400;
    throw error;
  }

  // Compare OTP
  if (user.otp_code !== otpCode) {
    const error = new Error('Invalid verification code');
    error.statusCode = 400;
    throw error;
  }

  // Clear OTP from DB
  await userService.clearOtp(user.id);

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

  // Generate tokens (same as manual login path)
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
  adminLogin,
  verifyOtp,
  googleLogin,
  refreshTokens,
};

