require('dotenv').config();
const app = require('./app');
const { pool, initializeDatabase } = require('./config/db');
const userService = require('./services/user.service');

const PORT = process.env.PORT || 8080;

// Bind the HTTP port immediately. Cloud Run (and most container platforms)
// requires the container to start listening within a short startup window —
// gating that on the database being reachable turns a slow or temporarily
// unreachable DB into a hard container-startup failure instead of a normal,
// recoverable runtime condition.
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});

// Connect, initialize the schema, and seed the super-admin in the
// background, retrying with backoff instead of crashing the process — a
// crashed process just repeats the same container-startup failure on Cloud
// Run, whereas a live-but-degraded server can recover on its own once the DB
// becomes reachable again.
const connectWithRetry = async (attempt = 1, maxAttempts = 10, delayMs = 5000) => {
  try {
    await pool.query('SELECT NOW()');
    console.log('PostgreSQL connected successfully!');
    await initializeDatabase();
    await userService.ensureSuperAdmin();
  } catch (err) {
    console.error(`Database initialization attempt ${attempt}/${maxAttempts} failed:`, err.message);
    if (attempt >= maxAttempts) {
      console.error('Giving up on database initialization after max retries — auth routes that need the DB will keep failing until connectivity is restored.');
      return;
    }
    setTimeout(() => connectWithRetry(attempt + 1, maxAttempts, delayMs), delayMs);
  }
};

connectWithRetry();
