const errorHandler = (err, req, res, next) => {
  // Use custom error status code or fall back to 500
  let statusCode = err.statusCode || 500;
  let message = err.message || 'Internal Server Error';

  // Handle PostgreSQL unique constraint violations (e.g. duplicate email)
  if (err.code === '23505') {
    statusCode = 409;
    message = 'Account with this email already exists';
  }

  res.status(statusCode).json({
    success: false,
    message,
    stack: process.env.NODE_ENV === 'production' ? null : err.stack,
  });
};

module.exports = errorHandler;
