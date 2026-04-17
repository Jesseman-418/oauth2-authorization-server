const { verifyJWT } = require('../utils/jwt');
const { RevokedToken } = require('../db/models');

/**
 * Bearer token authentication middleware
 * Validates JWT access tokens from Authorization header
 */
function authenticate(options = {}) {
  const { requiredScope, requiredRole } = options;

  return (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Missing or malformed Authorization header. Expected: Bearer <token>',
      });
    }

    const token = authHeader.slice(7);

    try {
      const payload = verifyJWT(token);

      // Check if token has been revoked
      if (payload.jti && RevokedToken.isRevoked(payload.jti)) {
        return res.status(401).json({
          error: 'invalid_token',
          error_description: 'Token has been revoked',
        });
      }

      // Check token_type
      if (payload.token_type !== 'access_token') {
        return res.status(401).json({
          error: 'invalid_token',
          error_description: 'Token is not an access token',
        });
      }

      // Scope-based access control
      if (requiredScope) {
        const tokenScopes = (payload.scope || '').split(' ');
        if (!tokenScopes.includes(requiredScope)) {
          return res.status(403).json({
            error: 'insufficient_scope',
            error_description: `Required scope: ${requiredScope}`,
          });
        }
      }

      // Role-based access control
      if (requiredRole) {
        const roles = payload.roles || [];
        if (!roles.includes(requiredRole)) {
          return res.status(403).json({
            error: 'access_denied',
            error_description: `Required role: ${requiredRole}`,
          });
        }
      }

      // Attach decoded token to request
      req.auth = payload;
      next();
    } catch (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({
          error: 'invalid_token',
          error_description: 'Token has expired',
        });
      }
      return res.status(401).json({
        error: 'invalid_token',
        error_description: 'Token validation failed',
      });
    }
  };
}

module.exports = { authenticate };
