const jwt = require('jsonwebtoken');
const { ensureKeyPair } = require('./crypto');
const config = require('../config');

let _keys = null;

/**
 * Get the signing keys (lazy-loaded singleton)
 */
function getKeys() {
  if (!_keys) {
    _keys = ensureKeyPair();
  }
  return _keys;
}

/**
 * Sign a JWT with RS256
 * @param {object} payload - JWT payload claims
 * @param {object} options - Additional options (expiresIn, etc.)
 * @returns {string} Signed JWT
 */
function signJWT(payload, options = {}) {
  const keys = getKeys();
  const defaultOptions = {
    algorithm: 'RS256',
    issuer: config.issuer,
    keyid: keys.kid,
  };
  return jwt.sign(payload, keys.privateKey, { ...defaultOptions, ...options });
}

/**
 * Verify and decode a JWT
 * @param {string} token - The JWT string
 * @param {object} options - Verification options
 * @returns {object} Decoded payload
 * @throws {Error} If verification fails
 */
function verifyJWT(token, options = {}) {
  const keys = getKeys();
  const defaultOptions = {
    algorithms: ['RS256'],
    issuer: config.issuer,
  };
  return jwt.verify(token, keys.publicKey, { ...defaultOptions, ...options });
}

/**
 * Decode a JWT without verification (for inspection only)
 * @param {string} token - The JWT string
 * @returns {object|null} Decoded payload or null
 */
function decodeJWT(token) {
  return jwt.decode(token, { complete: true });
}

/**
 * Generate an Access Token (JWT)
 */
function generateAccessToken({ sub, clientId, scope, roles }) {
  const payload = {
    sub,
    client_id: clientId,
    scope: scope,
    roles: roles || [],
    token_type: 'access_token',
  };
  return signJWT(payload, {
    expiresIn: config.accessTokenTTL,
    audience: clientId,
  });
}

/**
 * Generate an ID Token (OpenID Connect)
 */
function generateIdToken({ sub, clientId, nonce, email, name, roles }) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub,
    aud: clientId,
    nonce: nonce || undefined,
    auth_time: now,
    email: email || undefined,
    name: name || undefined,
    roles: roles || [],
    token_type: 'id_token',
  };
  return signJWT(payload, {
    expiresIn: config.idTokenTTL,
  });
}

/**
 * Get the public key in PEM format
 */
function getPublicKey() {
  return getKeys().publicKey;
}

/**
 * Get the Key ID
 */
function getKid() {
  return getKeys().kid;
}

module.exports = {
  signJWT,
  verifyJWT,
  decodeJWT,
  generateAccessToken,
  generateIdToken,
  getPublicKey,
  getKid,
  getKeys,
};
