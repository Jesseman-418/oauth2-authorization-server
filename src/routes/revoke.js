const express = require('express');
const router = express.Router();
const { RefreshToken, RevokedToken } = require('../db/models');
const { decodeJWT } = require('../utils/jwt');

/**
 * POST /revoke - Token Revocation endpoint (RFC 7009)
 * Revokes an access token or refresh token
 *
 * Per RFC 7009, this endpoint always returns 200 OK
 * (even if the token is invalid or already revoked)
 */
router.post('/revoke', express.urlencoded({ extended: false }), (req, res) => {
  const { token, token_type_hint } = req.body;

  if (!token) {
    // Per RFC 7009, respond 200 even for missing token
    return res.status(200).json({ revoked: true });
  }

  try {
    if (token_type_hint === 'refresh_token' || !token_type_hint) {
      // Try as refresh token first
      const refreshToken = RefreshToken.findByToken(token);
      if (refreshToken) {
        RefreshToken.revoke(token);
        return res.status(200).json({ revoked: true });
      }
    }

    if (token_type_hint === 'access_token' || !token_type_hint) {
      // Try as access token (JWT)
      const decoded = decodeJWT(token);
      if (decoded && decoded.payload && decoded.payload.jti) {
        RevokedToken.revoke(decoded.payload.jti);
        return res.status(200).json({ revoked: true });
      }
    }
  } catch {
    // Swallow errors per RFC 7009
  }

  // Per RFC 7009: always return 200
  res.status(200).json({ revoked: true });
});

module.exports = router;
