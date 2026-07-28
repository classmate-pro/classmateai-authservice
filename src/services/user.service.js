const bcrypt = require('bcryptjs');
const db = require('../config/db');

const VALID_ROLES = ['user', 'educator', 'super_admin'];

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

/**
 * Update the user's OTP code and expiry.
 */
const updateOtp = async (userId, otpCode, expiresAt) => {
  const query = `
    UPDATE users
    SET otp_code = $1,
        otp_expires_at = $2
    WHERE id = $3
  `;
  await db.query(query, [otpCode, expiresAt, userId]);
};

/**
 * Clear the user's OTP code and expiry.
 */
const clearOtp = async (userId) => {
  const query = `
    UPDATE users
    SET otp_code = NULL,
        otp_expires_at = NULL
    WHERE id = $1
  `;
  await db.query(query, [userId]);
};

/**
 * List users for the admin dashboard, optionally filtered by a name/email search term.
 */
const findAllUsers = async ({ search = '', limit = 20, offset = 0 }) => {
  const query = `
    SELECT id, full_name, email, role, provider, is_active, is_email_verified, last_login_at, created_at
    FROM users
    WHERE ($1 = '' OR full_name ILIKE '%' || $1 || '%' OR email ILIKE '%' || $1 || '%')
    ORDER BY created_at DESC
    LIMIT $2 OFFSET $3
  `;
  const result = await db.query(query, [search, limit, offset]);
  return result.rows;
};

/**
 * Count users matching the same search filter as findAllUsers (for pagination).
 */
const countUsers = async (search = '') => {
  const query = `
    SELECT COUNT(*)::int AS count
    FROM users
    WHERE ($1 = '' OR full_name ILIKE '%' || $1 || '%' OR email ILIKE '%' || $1 || '%')
  `;
  const result = await db.query(query, [search]);
  return result.rows[0].count;
};

/**
 * Aggregate counts for the admin dashboard's stat cards.
 */
const getUserStats = async () => {
  const query = `
    SELECT
      COUNT(*)::int AS total,
      COUNT(*) FILTER (WHERE is_active)::int AS active,
      COUNT(*) FILTER (WHERE NOT is_active)::int AS inactive,
      COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '7 days')::int AS "newLast7Days",
      COUNT(*) FILTER (WHERE role = 'user')::int AS "roleUser",
      COUNT(*) FILTER (WHERE role = 'educator')::int AS "roleEducator",
      COUNT(*) FILTER (WHERE role = 'super_admin')::int AS "roleSuperAdmin"
    FROM users
  `;
  const result = await db.query(query);
  const row = result.rows[0];
  return {
    total: row.total,
    active: row.active,
    inactive: row.inactive,
    newLast7Days: row.newLast7Days,
    byRole: {
      user: row.roleUser,
      educator: row.roleEducator,
      super_admin: row.roleSuperAdmin,
    },
  };
};

/**
 * Update a user's role and/or active status (admin-only operation).
 */
const updateUser = async (id, { role, isActive } = {}) => {
  const fields = [];
  const values = [];
  let i = 1;

  if (role !== undefined) {
    fields.push(`role = $${i++}`);
    values.push(role);
  }
  if (isActive !== undefined) {
    fields.push(`is_active = $${i++}`);
    values.push(isActive);
  }

  if (fields.length === 0) {
    return findById(id);
  }

  fields.push('updated_at = CURRENT_TIMESTAMP');
  values.push(id);

  const query = `UPDATE users SET ${fields.join(', ')} WHERE id = $${i} RETURNING *`;
  const result = await db.query(query, values);
  return result.rows[0] ? sanitizeUser(result.rows[0]) : null;
};

/**
 * Bootstrap the designated super admin account from env vars on server startup.
 * Creates the account if it doesn't exist yet; promotes it to super_admin if it
 * already exists under a different role. No-op if the env vars aren't set.
 */
const ensureSuperAdmin = async () => {
  const email = process.env.SUPER_ADMIN_EMAIL;
  const password = process.env.SUPER_ADMIN_PASSWORD;
  const name = process.env.SUPER_ADMIN_NAME || 'Super Admin';

  if (!email || !password) {
    console.log('SUPER_ADMIN_EMAIL/SUPER_ADMIN_PASSWORD not set — skipping super admin bootstrap.');
    return;
  }

  const existing = await findByEmailWithPassword(email);
  if (existing) {
    if (existing.role !== 'super_admin') {
      await db.query('UPDATE users SET role = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2', ['super_admin', existing.id]);
      console.log(`Promoted existing user ${email} to super_admin.`);
    }
    return;
  }

  const salt = await bcrypt.genSalt(10);
  const passwordHash = await bcrypt.hash(password, salt);

  await db.query(
    `INSERT INTO users (full_name, email, password_hash, role, provider, is_email_verified, is_active)
     VALUES ($1, $2, $3, 'super_admin', 'local', true, true)`,
    [name, email, passwordHash]
  );
  console.log(`Super admin account created for ${email}.`);
};

module.exports = {
  VALID_ROLES,
  findById,
  findByEmailWithPassword,
  createUserLocal,
  createOrLinkGoogleUser,
  updateLastLogin,
  updateOtp,
  clearOtp,
  sanitizeUser,
  findAllUsers,
  countUsers,
  getUserStats,
  updateUser,
  ensureSuperAdmin,
};


