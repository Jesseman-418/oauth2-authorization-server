const express = require('express');
const router = express.Router();
const { Client } = require('../db/models');
const { OAuthError } = require('../middleware/errorHandler');

/**
 * POST /clients - OAuth Client Registration endpoint
 * Registers a new OAuth client application
 */
router.post('/clients', express.json(), (req, res, next) => {
  try {
    const { name, redirect_uris, allowed_scopes, grant_types, is_confidential } = req.body;

    // Validate required fields
    if (!name) {
      throw new OAuthError('invalid_request', 'Client name is required');
    }

    if (!redirect_uris || (Array.isArray(redirect_uris) && redirect_uris.length === 0)) {
      throw new OAuthError('invalid_request', 'At least one redirect_uri is required');
    }

    // Validate redirect URIs
    const uris = Array.isArray(redirect_uris) ? redirect_uris : [redirect_uris];
    for (const uri of uris) {
      try {
        new URL(uri);
      } catch {
        throw new OAuthError('invalid_request', `Invalid redirect_uri: ${uri}`);
      }
    }

    const isConfidential = is_confidential !== false;

    const client = Client.create({
      name,
      redirectUris: uris,
      allowedScopes: allowed_scopes || 'openid profile email offline_access read',
      grantTypes: grant_types || 'authorization_code refresh_token',
      isConfidential,
    });

    const response = {
      client_id: client.id,
      client_name: client.name,
      redirect_uris: client.redirectUris,
      allowed_scopes: client.allowedScopes,
      grant_types: client.grantTypes,
      is_confidential: isConfidential,
    };

    // Only include secret for confidential clients, and only at creation time
    if (isConfidential && client.secret) {
      response.client_secret = client.secret;
      response.client_secret_warning = 'Store this secret securely. It will not be shown again.';
    }

    res.status(201).json(response);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
