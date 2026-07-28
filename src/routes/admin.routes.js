const express = require('express');
const router = express.Router();
const { listUsers, getStats, updateUser } = require('../controllers/admin.controller');
const { protect, restrictTo } = require('../middlewares/auth.middleware');

// Every route below requires a valid access token AND role === 'super_admin'.
router.use(protect, restrictTo('super_admin'));

router.get('/stats', getStats);
router.get('/users', listUsers);
router.patch('/users/:id', updateUser);

module.exports = router;
