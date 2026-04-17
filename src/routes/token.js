const express = require('express');
const router = express.Router();
const { Client, User, AuthCode, RefreshToken } = require('../db/models');
const { generateAccessToken, generateIdToken } = require('../utils/jwt');
const { verifyCodeChallenge } = require('../utils/pkce');
const { generateUUID } = require('../utils/crypto');
const { OAuthError } = require('../middleware/errorHandler');
const { tokenRateLimit } = require('../middleware/rateLimit');

// Apply rate limiting
router.use(tokenRateLimit);

/**
 * POST /token - Token endpoint
 * Supports: authorization_code, client_credentials, refresh_token
 */
router.post('/token', express.urlencoded({ extended: false }), (req, res, next) => {
  try {
    const { grant_type } = req.body;

    switch (grant_type) {
      case 'authorization_code':
        return handleAuthorizationCode(req, res);
      case 'client_credentials':
        return handleClientCredentials(req, res);
      case 'refresh_token':
        return handleRefreshToken(req, res);
      default:
        throw new OAuthError('unsupported_grant_type', `Grant type "${grant_type}" is not supported`);
    }
  } catch (err) {
    next(err);
  }
});

/**
 * Authorization Code Grant (RFC 6749 Section 4.1)
 */
function handleAuthorizationCode(req, res) {
  const { code, redirect_uri, client_id, client_secret, code_verifier } = req.body;

  if (!code) {
    throw new OAuthError('invalid_request', 'Missing authorization code');
  }

  // Find and validate authorization code
  const authCode = AuthCode.findByCode(code);
  if (!AuthCode.isValid(authCode)) {
    throw new OAuthError('invalid_grant', 'Authorization code is invalid, expired, or already used');
  }

  // Validate client
  const client = Client.findById(authCode.client_id);
  if (!client) {
    throw new OAuthError('invalid_client', 'Client not found');
  }

  // Client authentication
  if (client.is_confidential) {
    if (!client_secret || !Client.verifySecret(client, client_secret)) {
      throw new OAuthError('invalid_client', 'Client authentication failed', 401);
    }
  }

  // Verify client_id matches
  if (client_id && client_id !== authCode.client_id) {
    throw new OAuthError('invalid_grant', 'client_id mismatch');
  }

  // Verify redirect_uri matches
  if (redirect_uri && redirect_uri !== authCode.redirect_uri) {
    throw new OAuthError('invalid_grant', 'redirect_uri mismatch');
  }

  // PKCE verification
  if (authCode.code_challenge) {
    if (!code_verifier) {
      throw new OAuthError('invalid_request', 'Missing code_verifier for PKCE');
    }
    if (!verifyCodeChallenge(code_verifier, authCode.code_challenge, authCode.code_challenge_method || 'S256')) {
      throw new OAuthError('invalid_grant', 'PKCE code_verifier validation failed');
    }
  }

  // Mark code as used (single-use)
  AuthCode.markUsed(code);

  // Get user for ID token claims
  const user = User.findById(authCode.user_id);

  // Generate tokens
  const jti = generateUUID();
  const scope = authCode.scope || 'openid';
  const accessToken = generateAccessToken({
    sub: user.id,
    clientId: client.id,
    scope,
    roles: [user.role],
  });

  const response = {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope,
  };

  // Generate ID token if openid scope requested
  if (scope.includes('openid')) {
    response.id_token = generateIdToken({
      sub: user.id,
      clientId: client.id,
      nonce: authCode.nonce,
      email: user.email,
      name: user.name,
      roles: [user.role],
    });
  }

  // Generate refresh token if offline_access scope or client supports it
  if (scope.includes('offline_access') || Client.hasGrantType(client, 'refresh_token')) {
    const refreshResult = RefreshToken.create({
      clientId: client.id,
      userId: user.id,
      scope,
    });
    response.refresh_token = refreshResult.token;
  }

  res.json(response);
}

/**
 * Client Credentials Grant (RFC 6749 Section 4.4)
 */
function handleClientCredentials(req, res) {
  const { client_id, client_secret, scope } = req.body;

  if (!client_id || !client_secret) {
    throw new OAuthError('invalid_client', 'client_id and client_secret are required', 401);
  }

  const client = Client.findById(client_id);
  if (!client) {
    throw new OAuthError('invalid_client', 'Client not found', 401);
  }

  if (!Client.hasGrantType(client, 'client_credentials')) {
    throw new OAuthError('unauthorized_client', 'Client is not authorized for client_credentials grant');
  }

  if (!Client.verifySecret(client, client_secret)) {
    throw new OAuthError('invalid_client', 'Client authentication failed', 401);
  }

  // Validate and filter scopes (no openid for client_credentials)
  const requestedScope = (scope || 'read').replace('openid', '').trim() || 'read';

  const accessToken = generateAccessToken({
    sub: client.id,
    clientId: client.id,
    scope: requestedScope,
    roles: [],
  });

  res.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope: requestedScope,
  });
}

/**
 * Refresh Token Grant (RFC 6749 Section 6)
 * Implements token rotation: old token is revoked, new one issued
 */
function handleRefreshToken(req, res) {
  const { refresh_token, client_id, client_secret, scope } = req.body;

  if (!refresh_token) {
    throw new OAuthError('invalid_request', 'Missing refresh_token');
  }

  const storedToken = RefreshToken.findByToken(refresh_token);

  // Detect token reuse (rotation security)
  if (storedToken && storedToken.revoked) {
    // A revoked token was reused — compromise detected!
    // Revoke the entire token family
    RefreshToken.revokeFamily(storedToken.family);
    console.warn(`[Security] Refresh token reuse detected for family ${storedToken.family}. All tokens in family revoked.`);
    throw new OAuthError('invalid_grant', 'Refresh token has been revoked. Possible token theft detected.', 400);
  }

  if (!RefreshToken.isValid(storedToken)) {
    throw new OAuthError('invalid_grant', 'Refresh token is invalid or expired');
  }

  // Validate client
  const client = Client.findById(storedToken.client_id);
  if (!client) {
    throw new OAuthError('invalid_client', 'Client not found');
  }

  if (client_id && client_id !== storedToken.client_id) {
    throw new OAuthError('invalid_grant', 'client_id mismatch');
  }

  if (client.is_confidential) {
    if (!client_secret || !Client.verifySecret(client, client_secret)) {
      throw new OAuthError('invalid_client', 'Client authentication failed', 401);
    }
  }

  // Revoke the old refresh token (rotation)
  RefreshToken.revoke(refresh_token);

  // Use narrowed scope if requested, otherwise keep original
  const grantedScope = scope || storedToken.scope;

  const user = User.findById(storedToken.user_id);

  // Issue new access token
  const accessToken = generateAccessToken({
    sub: user.id,
    clientId: client.id,
    scope: grantedScope,
    roles: [user.role],
  });

  // Issue new refresh token (same family for rotation tracking)
  const newRefreshToken = RefreshToken.create({
    clientId: client.id,
    userId: user.id,
    scope: grantedScope,
    family: storedToken.family,
  });

  const response = {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: 3600,
    scope: grantedScope,
    refresh_token: newRefreshToken.token,
  };

  // Include new ID token if openid scope
  if (grantedScope.includes('openid')) {
    response.id_token = generateIdToken({
      sub: user.id,
      clientId: client.id,
      email: user.email,
      name: user.name,
      roles: [user.role],
    });
  }

  res.json(response);
}

module.exports = router;
