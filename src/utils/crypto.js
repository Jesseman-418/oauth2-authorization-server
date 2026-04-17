const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const config = require('../config');

/**
 * Generate a cryptographically secure random string
 */
function generateRandomString(length = 32) {
  return crypto.randomBytes(length).toString('hex').slice(0, length);
}

/**
 * Generate a UUID v4
 */
function generateUUID() {
  return crypto.randomUUID();
}

/**
 * Generate RSA key pair for JWT signing (RS256)
 * Auto-generates on first run, persists to .keys/ directory
 */
function ensureKeyPair() {
  const privateKeyPath = path.join(config.keysDir, 'private.pem');
  const publicKeyPath = path.join(config.keysDir, 'public.pem');
  const kidPath = path.join(config.keysDir, 'kid.txt');

  if (!fs.existsSync(config.keysDir)) {
    fs.mkdirSync(config.keysDir, { recursive: true });
  }

  if (fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
    return {
      privateKey: fs.readFileSync(privateKeyPath, 'utf8'),
      publicKey: fs.readFileSync(publicKeyPath, 'utf8'),
      kid: fs.existsSync(kidPath) ? fs.readFileSync(kidPath, 'utf8').trim() : generateKid(),
    };
  }

  console.log('[KeyGen] Generating RSA-2048 key pair for JWT signing...');

  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const kid = generateKid();

  fs.writeFileSync(privateKeyPath, privateKey, { mode: 0o600 });
  fs.writeFileSync(publicKeyPath, publicKey, { mode: 0o644 });
  fs.writeFileSync(kidPath, kid, { mode: 0o644 });

  console.log('[KeyGen] RSA key pair generated and saved to .keys/');

  return { privateKey, publicKey, kid };
}

/**
 * Generate a Key ID (kid) for JWKS
 */
function generateKid() {
  return crypto.randomBytes(16).toString('hex');
}

/**
 * Convert PEM public key to JWK format for JWKS endpoint
 */
function publicKeyToJWK(publicKeyPem, kid) {
  const publicKey = crypto.createPublicKey(publicKeyPem);
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    kty: jwk.kty,
    use: 'sig',
    alg: 'RS256',
    kid: kid,
    n: jwk.n,
    e: jwk.e,
  };
}

/**
 * Hash a string with SHA-256
 */
function sha256(input) {
  return crypto.createHash('sha256').update(input).digest();
}

/**
 * Base64url encode a buffer
 */
function base64url(buffer) {
  return buffer.toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

module.exports = {
  generateRandomString,
  generateUUID,
  ensureKeyPair,
  publicKeyToJWK,
  sha256,
  base64url,
};
