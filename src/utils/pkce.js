const { sha256, base64url } = require('./crypto');

/**
 * PKCE (RFC 7636) - Proof Key for Code Exchange
 *
 * Validates code_verifier against stored code_challenge
 * Supports both 'plain' and 'S256' challenge methods
 */

/**
 * Verify a PKCE code_verifier against a code_challenge
 * @param {string} codeVerifier - The verifier sent in the token request
 * @param {string} codeChallenge - The challenge stored from the authorization request
 * @param {string} codeChallengeMethod - 'S256' or 'plain'
 * @returns {boolean}
 */
function verifyCodeChallenge(codeVerifier, codeChallenge, codeChallengeMethod) {
  if (!codeVerifier || !codeChallenge) {
    return false;
  }

  if (codeChallengeMethod === 'S256') {
    const hash = sha256(codeVerifier);
    const computed = base64url(hash);
    return computed === codeChallenge;
  }

  if (codeChallengeMethod === 'plain') {
    return codeVerifier === codeChallenge;
  }

  return false;
}

/**
 * Validate code_verifier format per RFC 7636
 * Must be 43-128 characters, using [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
 */
function isValidCodeVerifier(codeVerifier) {
  if (!codeVerifier) return false;
  if (codeVerifier.length < 43 || codeVerifier.length > 128) return false;
  return /^[A-Za-z0-9\-._~]+$/.test(codeVerifier);
}

/**
 * Validate code_challenge_method
 */
function isValidChallengeMethod(method) {
  return method === 'S256' || method === 'plain';
}

module.exports = {
  verifyCodeChallenge,
  isValidCodeVerifier,
  isValidChallengeMethod,
};
