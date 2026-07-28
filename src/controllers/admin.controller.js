const userService = require('../services/user.service');

/**
 * List users for the admin dashboard's user table, with optional search + pagination.
 */
const listUsers = async (req, res, next) => {
  try {
    const { search = '', page = 1, limit = 20 } = req.query;
    const pageNum = Math.max(parseInt(page, 10) || 1, 1);
    const limitNum = Math.min(Math.max(parseInt(limit, 10) || 20, 1), 100);
    const offset = (pageNum - 1) * limitNum;

    const [users, total] = await Promise.all([
      userService.findAllUsers({ search, limit: limitNum, offset }),
      userService.countUsers(search),
    ]);

    res.status(200).json({
      success: true,
      users,
      total,
      page: pageNum,
      limit: limitNum,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * Aggregate stats for the admin dashboard's overview cards.
 */
const getStats = async (req, res, next) => {
  try {
    const stats = await userService.getUserStats();
    res.status(200).json({ success: true, stats });
  } catch (error) {
    next(error);
  }
};

/**
 * Update a user's role and/or active status.
 */
const updateUser = async (req, res, next) => {
  try {
    const { id } = req.params;
    const { role, isActive } = req.body;

    if (role !== undefined && !userService.VALID_ROLES.includes(role)) {
      return res.status(400).json({ message: `Role must be one of: ${userService.VALID_ROLES.join(', ')}` });
    }

    // Guard rails so a super admin can't lock themselves out of the panel.
    if (id === req.user.id && role !== undefined && role !== 'super_admin') {
      return res.status(400).json({ message: 'You cannot remove your own super admin role' });
    }
    if (id === req.user.id && isActive === false) {
      return res.status(400).json({ message: 'You cannot deactivate your own account' });
    }

    const updated = await userService.updateUser(id, { role, isActive });
    if (!updated) {
      return res.status(404).json({ message: 'User not found' });
    }

    res.status(200).json({ success: true, user: updated });
  } catch (error) {
    next(error);
  }
};

module.exports = {
  listUsers,
  getStats,
  updateUser,
};
