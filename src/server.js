require('dotenv').config();
const app = require('./app');
const { pool, initializeDatabase } = require('./config/db');
const userService = require('./services/user.service');

const PORT = process.env.PORT || 5000;

// Test DB Connection, initialize table schema, and start server
pool.query('SELECT NOW()')
  .then(async () => {
    console.log('PostgreSQL Connected to Neon successfully!');
    await initializeDatabase();
    await userService.ensureSuperAdmin();
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Database initialization/connection failed:', err.message);
    process.exit(1);
  });
