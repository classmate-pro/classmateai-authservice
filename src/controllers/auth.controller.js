const authService = require('../services/auth.service');
const userService = require('../services/user.service');

/**
 * Helper utility to attach the HTTP-only refresh token cookie to response.
 */
const setRefreshTokenCookie = (res, token) => {
  const isProduction = process.env.NODE_ENV === 'production';
  res.cookie('refreshToken', token, {
    httpOnly: true,
    secure: isProduction, // HTTPS only in production (Cloud Run terminates TLS)
    // The frontend (classmateai.co.in) and this API live on different domains
    // in production, so the cookie must be SameSite=None (requires Secure) to
    // be sent on cross-site XHR at all — 'lax' is dropped from cross-site
    // fetch/XHR by browsers regardless of method, which would break refresh.
    sameSite: isProduction ? 'none' : 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days (matching JWT refresh token lifespan)
  });
};

/**
 * Helper utility to clear the refresh token cookie on logout.
 */
const clearRefreshTokenCookie = (res) => {
  const isProduction = process.env.NODE_ENV === 'production';
  res.clearCookie('refreshToken', {
    httpOnly: true,
    secure: isProduction,
    sameSite: isProduction ? 'none' : 'lax',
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
/**
 * Handle user manual login
 */
const login = async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const result = await authService.login({ email, password });

    if (result.otpRequired) {
      return res.status(200).json({
        success: true,
        otpRequired: true,
        email: result.email,
        message: result.message,
      });
    }

    setRefreshTokenCookie(res, result.refreshToken);

    res.status(200).json({
      success: true,
      message: 'User logged in successfully',
      user: result.user,
      accessToken: result.accessToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Handle super-admin login (role-restricted). Same OTP flow as `login`,
 * completed via the shared /verify-otp endpoint.
 */
const adminLogin = async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const result = await authService.adminLogin({ email, password });

    res.status(200).json({
      success: true,
      otpRequired: true,
      email: result.email,
      message: result.message,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Handle OTP verification to complete manual login
 */
const verifyOtp = async (req, res, next) => {
  try {
    const { email, otpCode } = req.body;
    
    if (!email || !otpCode) {
      return res.status(400).json({ message: 'Email and verification code are required' });
    }

    const { user, accessToken, refreshToken } = await authService.verifyOtp({ email, otpCode });

    setRefreshTokenCookie(res, refreshToken);

    res.status(200).json({
      success: true,
      message: 'OTP verified successfully. User logged in.',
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
  adminLogin,
  verifyOtp,
  googleLogin,
  logout,
  refresh,
  getMe,
};
