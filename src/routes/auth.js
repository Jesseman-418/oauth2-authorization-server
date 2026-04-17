const express = require('express');
const router = express.Router();
const { Client, User, AuthCode, Consent } = require('../db/models');
const { validateScopes, filterScopes } = require('../utils/scopes');
const { isValidChallengeMethod } = require('../utils/pkce');
const { OAuthError } = require('../middleware/errorHandler');
const fs = require('fs');
const path = require('path');

// Load HTML templates
const loginTemplate = fs.readFileSync(path.join(__dirname, '..', 'views', 'login.html'), 'utf8');
const consentTemplate = fs.readFileSync(path.join(__dirname, '..', 'views', 'consent.html'), 'utf8');

/**
 * GET /authorize - Authorization endpoint
 * Initiates the Authorization Code flow
 * Renders login page or consent screen
 */
router.get('/authorize', (req, res, next) => {
  try {
    const {
      response_type,
      client_id,
      redirect_uri,
      scope,
      state,
      code_challenge,
      code_challenge_method,
      nonce,
    } = req.query;

    // Validate response_type
    if (response_type !== 'code') {
      throw new OAuthError('unsupported_response_type', 'Only "code" response_type is supported', 400, state);
    }

    // Validate client
    const client = Client.findById(client_id);
    if (!client) {
      throw new OAuthError('invalid_client', 'Unknown client_id', 401, state);
    }

    // Validate redirect_uri
    if (!redirect_uri || !Client.hasRedirectUri(client, redirect_uri)) {
      throw new OAuthError('invalid_request', 'Invalid or missing redirect_uri', 400, state);
    }

    // Validate scopes
    const scopeResult = validateScopes(scope);
    if (!scopeResult.valid) {
      throw new OAuthError('invalid_scope', `Invalid scopes: ${scopeResult.invalid.join(', ')}`, 400, state);
    }

    // Validate PKCE for public clients
    if (!client.is_confidential) {
      if (!code_challenge) {
        throw new OAuthError('invalid_request', 'PKCE code_challenge is required for public clients', 400, state);
      }
    }

    if (code_challenge && code_challenge_method && !isValidChallengeMethod(code_challenge_method)) {
      throw new OAuthError('invalid_request', 'Unsupported code_challenge_method. Use S256 or plain.', 400, state);
    }

    // Render login page with authorization params embedded
    const params = JSON.stringify({
      response_type,
      client_id,
      redirect_uri,
      scope: scope || '',
      state: state || '',
      code_challenge: code_challenge || '',
      code_challenge_method: code_challenge_method || 'S256',
      nonce: nonce || '',
      client_name: client.name,
    });

    const html = loginTemplate.replace('{{PARAMS}}', params);
    res.type('html').send(html);
  } catch (err) {
    next(err);
  }
});

/**
 * POST /authorize/login - Handle login form submission
 */
router.post('/authorize/login', express.urlencoded({ extended: false }), (req, res, next) => {
  try {
    const { username, password, ...authParams } = req.body;

    // Authenticate user
    const user = User.findByUsername(username);
    if (!user || !User.verifyPassword(user, password)) {
      // Re-render login with error
      const params = JSON.stringify({
        response_type: authParams.response_type,
        client_id: authParams.client_id,
        redirect_uri: authParams.redirect_uri,
        scope: authParams.scope || '',
        state: authParams.state || '',
        code_challenge: authParams.code_challenge || '',
        code_challenge_method: authParams.code_challenge_method || 'S256',
        nonce: authParams.nonce || '',
        client_name: authParams.client_name || '',
        error: 'Invalid username or password',
      });
      const html = loginTemplate.replace('{{PARAMS}}', params);
      return res.type('html').send(html);
    }

    const client = Client.findById(authParams.client_id);
    const requestedScope = authParams.scope || 'openid';

    // Check for existing consent
    if (Consent.hasConsent(user.id, authParams.client_id, requestedScope)) {
      // Skip consent screen - issue code directly
      return issueAuthCode(res, {
        clientId: authParams.client_id,
        userId: user.id,
        redirectUri: authParams.redirect_uri,
        scope: requestedScope,
        codeChallenge: authParams.code_challenge,
        codeChallengeMethod: authParams.code_challenge_method,
        nonce: authParams.nonce,
        state: authParams.state,
      });
    }

    // Show consent screen
    const scopeList = requestedScope.split(' ').filter(Boolean);
    const consentParams = JSON.stringify({
      client_id: authParams.client_id,
      client_name: client.name,
      redirect_uri: authParams.redirect_uri,
      scope: requestedScope,
      scope_list: scopeList,
      state: authParams.state || '',
      code_challenge: authParams.code_challenge || '',
      code_challenge_method: authParams.code_challenge_method || 'S256',
      nonce: authParams.nonce || '',
      user_id: user.id,
      username: user.username,
    });

    const html = consentTemplate.replace('{{PARAMS}}', consentParams);
    res.type('html').send(html);
  } catch (err) {
    next(err);
  }
});

/**
 * POST /authorize/consent - Handle consent form submission
 */
router.post('/authorize/consent', express.urlencoded({ extended: false }), (req, res, next) => {
  try {
    const { decision, user_id, client_id, redirect_uri, scope, state, code_challenge, code_challenge_method, nonce } = req.body;

    if (decision === 'deny') {
      const redirectUrl = new URL(redirect_uri);
      redirectUrl.searchParams.set('error', 'access_denied');
      redirectUrl.searchParams.set('error_description', 'User denied the authorization request');
      if (state) redirectUrl.searchParams.set('state', state);
      return res.redirect(redirectUrl.toString());
    }

    // Save consent
    Consent.grant(user_id, client_id, scope);

    // Issue authorization code
    return issueAuthCode(res, {
      clientId: client_id,
      userId: user_id,
      redirectUri: redirect_uri,
      scope,
      codeChallenge: code_challenge,
      codeChallengeMethod: code_challenge_method,
      nonce,
      state,
    });
  } catch (err) {
    next(err);
  }
});

/**
 * Helper: Issue an authorization code and redirect
 */
function issueAuthCode(res, { clientId, userId, redirectUri, scope, codeChallenge, codeChallengeMethod, nonce, state }) {
  const code = AuthCode.create({
    clientId,
    userId,
    redirectUri,
    scope,
    codeChallenge: codeChallenge || null,
    codeChallengeMethod: codeChallengeMethod || null,
    nonce: nonce || null,
  });

  const redirectUrl = new URL(redirectUri);
  redirectUrl.searchParams.set('code', code);
  if (state) {
    redirectUrl.searchParams.set('state', state);
  }

  return res.redirect(redirectUrl.toString());
}

module.exports = router;
