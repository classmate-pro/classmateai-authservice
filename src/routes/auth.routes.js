const express = require('express');
const router = express.Router();
const {
  register,
  login,
  adminLogin,
  verifyOtp,
  googleLogin,
  logout,
  refresh,
  getMe,
} = require('../controllers/auth.controller');

const { protect } = require('../middlewares/auth.middleware');
const {
  validateRegister,
  validateLogin,
  validateGoogle,
} = require('../middlewares/validate.middleware');

// Public endpoints
router.post('/register', validateRegister, register);
router.post('/login', validateLogin, login);
router.post('/admin/login', validateLogin, adminLogin);
router.post('/verify-otp', verifyOtp);
router.post('/google', validateGoogle, googleLogin);
router.post('/refresh', refresh);

// Protected endpoints
router.post('/logout', protect, logout);
router.get('/me', protect, getMe);

module.exports = router;
