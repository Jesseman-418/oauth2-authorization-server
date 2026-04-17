const express = require('express');
const router = express.Router();
const config = require('../config');
const { getKeys } = require('../utils/jwt');
const { publicKeyToJWK } = require('../utils/crypto');

/**
 * GET /.well-known/openid-configuration
 * OpenID Connect Discovery endpoint
 * RFC: https://openid.net/specs/openid-connect-discovery-1_0.html
 */
router.get('/.well-known/openid-configuration', (req, res) => {
  const issuer = config.issuer;

  res.json({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    registration_endpoint: `${issuer}/clients`,
    revocation_endpoint: `${issuer}/revoke`,

    // Supported features
    scopes_supported: ['openid', 'profile', 'email', 'offline_access', 'read', 'write', 'admin'],
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'client_credentials', 'refresh_token'],
    subject_types_supported: ['public'],

    // Token signing
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_post', 'none'],

    // PKCE
    code_challenge_methods_supported: ['S256', 'plain'],

    // Claims
    claims_supported: [
      'sub', 'iss', 'aud', 'exp', 'iat', 'nonce',
      'name', 'preferred_username', 'email', 'email_verified',
      'role', 'updated_at',
    ],
  });
});

/**
 * GET /.well-known/jwks.json
 * JSON Web Key Set endpoint
 * RFC: https://datatracker.ietf.org/doc/html/rfc7517
 */
router.get('/.well-known/jwks.json', (req, res) => {
  const keys = getKeys();
  const jwk = publicKeyToJWK(keys.publicKey, keys.kid);

  res.json({
    keys: [jwk],
  });
});

module.exports = router;
