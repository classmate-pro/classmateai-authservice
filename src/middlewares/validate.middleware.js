/**
 * Simple validation helper middleware to sanitize and validate registration,
 * login, and google login request parameters.
 */

const validateRegister = (req, res, next) => {
  const { name, email, password } = req.body;

  if (!name || typeof name !== 'string' || name.trim().length === 0) {
    return res.status(400).json({ message: 'Valid name is required' });
  }

  if (!email || typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ message: 'Valid email address is required' });
  }

  if (!password || typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({ message: 'Password must be at least 6 characters long' });
  }

  next();
};

const validateLogin = (req, res, next) => {
  const { email, password } = req.body;

  if (!email || typeof email !== 'string' || !/^\S+@\S+\.\S+$/.test(email)) {
    return res.status(400).json({ message: 'Valid email address is required' });
  }

  if (!password || typeof password !== 'string' || password.length === 0) {
    return res.status(400).json({ message: 'Password is required' });
  }

  next();
};

const validateGoogle = (req, res, next) => {
  const { idToken } = req.body;

  if (!idToken || typeof idToken !== 'string' || idToken.trim().length === 0) {
    return res.status(400).json({ message: 'Google ID token (idToken) is required' });
  }

  next();
};

module.exports = {
  validateRegister,
  validateLogin,
  validateGoogle,
};
