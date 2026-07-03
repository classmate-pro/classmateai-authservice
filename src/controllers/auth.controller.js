const authService = require('../services/auth.service');
const userService = require('../services/user.service');

/**
 * Helper utility to attach the HTTP-only refresh token cookie to response.
 */
const setRefreshTokenCookie = (res, token) => {
  res.cookie('refreshToken', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', // Relaxed same-site for potential cross-domain auth
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days (matching JWT refresh token lifespan)
  });
};

/**
 * Helper utility to clear the refresh token cookie on logout.
 */
const clearRefreshTokenCookie = (res) => {
  res.clearCookie('refreshToken', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
  });
};

/**
 * Handle user registration
 */
const register = async (req, res, next) => {
  try {
    const { name, email, password } = req.body;
    const { user, accessToken, refreshToken } = await authService.register({ name, email, password });
    
    setRefreshTokenCookie(res, refreshToken);

    res.status(201).json({
      success: true,
      message: 'User registered successfully',
      user,
      accessToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Handle user manual login
 */
const login = async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const { user, accessToken, refreshToken } = await authService.login({ email, password });

    setRefreshTokenCookie(res, refreshToken);

    res.status(200).json({
      success: true,
      message: 'User logged in successfully',
      user,
      accessToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Handle Google authentication (Register/Login)
 */
const googleLogin = async (req, res, next) => {
  try {
    const { idToken } = req.body;
    const { user, accessToken, refreshToken } = await authService.googleLogin(idToken);

    setRefreshTokenCookie(res, refreshToken);

    res.status(200).json({
      success: true,
      message: 'Google Sign-In successful',
      user,
      accessToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Handle user logout
 */
const logout = async (req, res, next) => {
  try {
    clearRefreshTokenCookie(res);
    res.status(200).json({
      success: true,
      message: 'Logged out successfully',
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Refresh access and refresh tokens
 */
const refresh = async (req, res, next) => {
  try {
    const token = req.cookies.refreshToken || req.body.refreshToken;

    if (!token) {
      return res.status(401).json({ message: 'Refresh token is required' });
    }

    const { user, accessToken, refreshToken } = await authService.refreshTokens(token);
    setRefreshTokenCookie(res, refreshToken);

    res.status(200).json({
      success: true,
      accessToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Retrieve authenticated user profile info
 */
const getMe = async (req, res, next) => {
  try {
    // req.user is attached by the auth middleware
    const user = await userService.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    res.status(200).json({
      success: true,
      user,
    });
  } catch (error) {
    next(error);
  }
};

module.exports = {
  register,
  login,
  googleLogin,
  logout,
  refresh,
  getMe,
};
