const express = require('express');
const router = express.Router();
const { authenticate } = require('../middleware/authenticate');
const { User } = require('../db/models');
const { getClaimsForScopes } = require('../utils/scopes');

/**
 * GET /userinfo - OpenID Connect UserInfo endpoint
 * Returns claims about the authenticated user based on granted scopes
 * RFC: https://openid.net/specs/openid-connect-core-1_0.html#UserInfo
 */
router.get('/userinfo', authenticate({ requiredScope: 'openid' }), (req, res) => {
  const user = User.findById(req.auth.sub);

  if (!user) {
    return res.status(404).json({
      error: 'invalid_request',
      error_description: 'User not found',
    });
  }

  const scope = req.auth.scope || 'openid';
  const allowedClaims = new Set(getClaimsForScopes(scope));

  // Build response with only the claims the scopes permit
  const profile = User.getPublicProfile(user);
  const response = { sub: user.id };

  if (allowedClaims.has('name') || scope.includes('profile')) {
    response.name = profile.name;
    response.preferred_username = profile.preferred_username;
    response.updated_at = profile.updated_at;
  }

  if (allowedClaims.has('email') || scope.includes('email')) {
    response.email = profile.email;
    response.email_verified = profile.email_verified;
  }

  // Always include role (custom claim)
  response.role = profile.role;

  res.json(response);
});

module.exports = router;
