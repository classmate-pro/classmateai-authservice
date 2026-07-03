const db = require('../config/db');

/**
 * Sanitizes a user object to remove sensitive fields like password_hash.
 */
const sanitizeUser = (user) => {
  if (!user) return null;
  const sanitized = { ...user };
  delete sanitized.password_hash;
  return sanitized;
};

/**
 * Find user by ID.
 */
const findById = async (id) => {
  const query = 'SELECT * FROM users WHERE id = $1';
  const result = await db.query(query, [id]);
  return result.rows[0] ? sanitizeUser(result.rows[0]) : null;
};

/**
 * Find user by email (returns password_hash as well, for auth comparisons).
 */
const findByEmailWithPassword = async (email) => {
  const query = 'SELECT * FROM users WHERE email = $1';
  const result = await db.query(query, [email]);
  return result.rows[0] || null;
};

/**
 * Create a new user with manual registration.
 */
const createUserLocal = async ({ name, email, passwordHash }) => {
  const query = `
    INSERT INTO users (full_name, email, password_hash, provider, is_email_verified)
    VALUES ($1, $2, $3, 'local', false)
    RETURNING *
  `;
  const result = await db.query(query, [name, email, passwordHash]);
  return sanitizeUser(result.rows[0]);
};

/**
 * Create a new Google user or link Google provider to an existing local user.
 */
const createOrLinkGoogleUser = async ({ name, email, picture, sub }) => {
  // 1. Search for existing user by email
  const existingUserQuery = 'SELECT * FROM users WHERE email = $1';
  const checkResult = await db.query(existingUserQuery, [email]);
  const user = checkResult.rows[0];

  if (!user) {
    // User does not exist: Create new Google user
    const insertQuery = `
      INSERT INTO users (full_name, email, profile_image, provider, provider_id, is_email_verified)
      VALUES ($1, $2, $3, 'google', $4, true)
      RETURNING *
    `;
    const result = await db.query(insertQuery, [name, email, picture, sub]);
    return sanitizeUser(result.rows[0]);
  }

  // User exists: Link Google provider if it was a local account
  let updatedUser = user;
  
  if (user.provider === 'local') {
    const updateQuery = `
      UPDATE users
      SET provider = 'google',
          provider_id = COALESCE(provider_id, $1),
          profile_image = COALESCE(profile_image, $2),
          is_email_verified = true,
          updated_at = CURRENT_TIMESTAMP
      WHERE id = $3
      RETURNING *
    `;
    const result = await db.query(updateQuery, [sub, picture, user.id]);
    updatedUser = result.rows[0];
  } else if (!user.provider_id) {
    // If provider is already google, but provider_id is missing for some reason
    const updateQuery = `
      UPDATE users
      SET provider_id = $1,
          profile_image = COALESCE(profile_image, $2),
          updated_at = CURRENT_TIMESTAMP
      WHERE id = $3
      RETURNING *
    `;
    const result = await db.query(updateQuery, [sub, picture, user.id]);
    updatedUser = result.rows[0];
  }

  return sanitizeUser(updatedUser);
};

/**
 * Update the user's last login timestamp.
 */
const updateLastLogin = async (userId) => {
  const query = `
    UPDATE users
    SET last_login_at = CURRENT_TIMESTAMP
    WHERE id = $1
  `;
  await db.query(query, [userId]);
};

module.exports = {
  findById,
  findByEmailWithPassword,
  createUserLocal,
  createOrLinkGoogleUser,
  updateLastLogin,
  sanitizeUser,
};
