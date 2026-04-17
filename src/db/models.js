const { queryOne, queryAll, execute } = require('./init');
const bcrypt = require('bcryptjs');
const { generateRandomString, generateUUID } = require('../utils/crypto');
const config = require('../config');

// ─── User Model ──────────────────────────────────────────────

const User = {
  create({ username, password, email, name, role = 'user' }) {
    const id = generateUUID();
    const passwordHash = bcrypt.hashSync(password, 12);
    execute(
      `INSERT INTO users (id, username, password_hash, email, name, role) VALUES (?, ?, ?, ?, ?, ?)`,
      [id, username, passwordHash, email || null, name || null, role]
    );
    return { id, username, email, name, role };
  },

  findById(id) {
    return queryOne('SELECT * FROM users WHERE id = ?', [id]);
  },

  findByUsername(username) {
    return queryOne('SELECT * FROM users WHERE username = ?', [username]);
  },

  verifyPassword(user, password) {
    return bcrypt.compareSync(password, user.password_hash);
  },

  getPublicProfile(user) {
    return {
      sub: user.id,
      name: user.name,
      preferred_username: user.username,
      email: user.email,
      email_verified: !!user.email_verified,
      role: user.role,
      updated_at: user.updated_at,
    };
  },
};

// ─── Client Model ────────────────────────────────────────────

const Client = {
  create({ name, redirectUris, allowedScopes, grantTypes, isConfidential = true }) {
    const id = generateUUID();
    const secret = isConfidential ? generateRandomString(48) : null;
    const secretHash = secret ? bcrypt.hashSync(secret, 10) : null;

    execute(
      `INSERT INTO clients (id, secret_hash, name, redirect_uris, allowed_scopes, grant_types, is_confidential)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        secretHash,
        name,
        JSON.stringify(Array.isArray(redirectUris) ? redirectUris : [redirectUris]),
        allowedScopes || 'openid profile email',
        grantTypes || 'authorization_code refresh_token',
        isConfidential ? 1 : 0,
      ]
    );

    return { id, secret, name, redirectUris, allowedScopes, grantTypes };
  },

  findById(id) {
    const client = queryOne('SELECT * FROM clients WHERE id = ?', [id]);
    if (client) {
      client.redirect_uris = JSON.parse(client.redirect_uris);
    }
    return client;
  },

  verifySecret(client, secret) {
    if (!client.secret_hash) return false;
    return bcrypt.compareSync(secret, client.secret_hash);
  },

  hasRedirectUri(client, uri) {
    return client.redirect_uris.includes(uri);
  },

  hasGrantType(client, grantType) {
    return client.grant_types.split(' ').includes(grantType);
  },

  hasScope(client, scope) {
    const allowed = client.allowed_scopes.split(' ');
    return scope.split(' ').every(s => allowed.includes(s));
  },
};

// ─── Authorization Code Model ────────────────────────────────

const AuthCode = {
  create({ clientId, userId, redirectUri, scope, codeChallenge, codeChallengeMethod, nonce }) {
    const code = generateRandomString(48);
    const expiresAt = Math.floor(Date.now() / 1000) + config.authCodeTTL;

    execute(
      `INSERT INTO auth_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [code, clientId, userId, redirectUri, scope, codeChallenge || null, codeChallengeMethod || null, nonce || null, expiresAt]
    );
    return code;
  },

  findByCode(code) {
    return queryOne('SELECT * FROM auth_codes WHERE code = ?', [code]);
  },

  markUsed(code) {
    execute('UPDATE auth_codes SET used = 1 WHERE code = ?', [code]);
  },

  isValid(authCode) {
    if (!authCode) return false;
    if (authCode.used) return false;
    if (authCode.expires_at < Math.floor(Date.now() / 1000)) return false;
    return true;
  },
};

// ─── Refresh Token Model ─────────────────────────────────────

const RefreshToken = {
  create({ clientId, userId, scope, family }) {
    const token = generateRandomString(64);
    const expiresAt = Math.floor(Date.now() / 1000) + config.refreshTokenTTL;
    const tokenFamily = family || generateRandomString(32);

    execute(
      `INSERT INTO refresh_tokens (token, client_id, user_id, scope, expires_at, family)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [token, clientId, userId, scope, expiresAt, tokenFamily]
    );
    return { token, family: tokenFamily };
  },

  findByToken(token) {
    return queryOne('SELECT * FROM refresh_tokens WHERE token = ?', [token]);
  },

  revoke(token) {
    execute('UPDATE refresh_tokens SET revoked = 1 WHERE token = ?', [token]);
  },

  revokeFamily(family) {
    execute('UPDATE refresh_tokens SET revoked = 1 WHERE family = ?', [family]);
  },

  isValid(refreshToken) {
    if (!refreshToken) return false;
    if (refreshToken.revoked) return false;
    if (refreshToken.expires_at < Math.floor(Date.now() / 1000)) return false;
    return true;
  },
};

// ─── Revoked Token Model ─────────────────────────────────────

const RevokedToken = {
  revoke(jti) {
    execute('INSERT OR IGNORE INTO revoked_tokens (jti) VALUES (?)', [jti]);
  },

  isRevoked(jti) {
    return !!queryOne('SELECT 1 FROM revoked_tokens WHERE jti = ?', [jti]);
  },
};

// ─── Consent Model ───────────────────────────────────────────

const Consent = {
  find(userId, clientId) {
    return queryOne('SELECT * FROM consents WHERE user_id = ? AND client_id = ?', [userId, clientId]);
  },

  grant(userId, clientId, scope) {
    execute(
      `INSERT OR REPLACE INTO consents (user_id, client_id, scope) VALUES (?, ?, ?)`,
      [userId, clientId, scope]
    );
  },

  hasConsent(userId, clientId, requestedScope) {
    const existing = this.find(userId, clientId);
    if (!existing) return false;
    const granted = new Set(existing.scope.split(' '));
    return requestedScope.split(' ').every(s => granted.has(s));
  },
};

module.exports = { User, Client, AuthCode, RefreshToken, RevokedToken, Consent };
