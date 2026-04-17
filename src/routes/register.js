const express = require('express');
const router = express.Router();
const { User } = require('../db/models');
const { OAuthError } = require('../middleware/errorHandler');

/**
 * POST /register - User registration endpoint
 * Creates a new user account
 */
router.post('/register', express.json(), (req, res, next) => {
  try {
    const { username, password, email, name, role } = req.body;

    // Validate required fields
    if (!username || !password) {
      throw new OAuthError('invalid_request', 'username and password are required');
    }

    if (username.length < 3 || username.length > 50) {
      throw new OAuthError('invalid_request', 'username must be 3-50 characters');
    }

    if (password.length < 8) {
      throw new OAuthError('invalid_request', 'password must be at least 8 characters');
    }

    // Check if username already exists
    const existing = User.findByUsername(username);
    if (existing) {
      throw new OAuthError('invalid_request', 'Username already taken', 409);
    }

    // Only allow admin role if explicitly set (in production, this would be restricted)
    const userRole = ['admin', 'user', 'viewer'].includes(role) ? role : 'user';

    const user = User.create({ username, password, email, name, role: userRole });

    res.status(201).json({
      id: user.id,
      username: user.username,
      email: user.email,
      name: user.name,
      role: user.role,
      message: 'User registered successfully',
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
