/**
 * Scope validation and hierarchy for OAuth 2.0 / OIDC
 *
 * Standard OIDC scopes: openid, profile, email
 * Custom scopes: read, write, admin
 */

const VALID_SCOPES = new Set([
  'openid',
  'profile',
  'email',
  'offline_access', // enables refresh tokens
  'read',
  'write',
  'admin',
]);

/**
 * Scope hierarchy - higher scopes include lower ones
 */
const SCOPE_HIERARCHY = {
  admin: ['admin', 'write', 'read'],
  write: ['write', 'read'],
  read: ['read'],
};

/**
 * Claims returned for each OIDC scope
 */
const SCOPE_CLAIMS = {
  openid: ['sub'],
  profile: ['name', 'preferred_username', 'updated_at'],
  email: ['email', 'email_verified'],
};

/**
 * Validate a space-separated scope string
 * @param {string} scopeString - Space-separated scopes
 * @returns {{ valid: boolean, scopes: string[], invalid: string[] }}
 */
function validateScopes(scopeString) {
  if (!scopeString) {
    return { valid: true, scopes: [], invalid: [] };
  }

  const requested = scopeString.split(' ').filter(Boolean);
  const valid = [];
  const invalid = [];

  for (const scope of requested) {
    if (VALID_SCOPES.has(scope)) {
      valid.push(scope);
    } else {
      invalid.push(scope);
    }
  }

  return {
    valid: invalid.length === 0,
    scopes: valid,
    invalid,
  };
}

/**
 * Filter requested scopes against allowed client scopes
 * @param {string[]} requested - Requested scopes
 * @param {string[]} allowed - Client's allowed scopes
 * @returns {string[]} Intersection of requested and allowed
 */
function filterScopes(requested, allowed) {
  const allowedSet = new Set(allowed);
  return requested.filter(s => allowedSet.has(s));
}

/**
 * Check if a scope string includes a specific scope (respecting hierarchy)
 * @param {string} grantedScopes - Space-separated granted scopes
 * @param {string} requiredScope - The scope to check for
 * @returns {boolean}
 */
function hasScope(grantedScopes, requiredScope) {
  const granted = grantedScopes.split(' ');
  for (const scope of granted) {
    if (scope === requiredScope) return true;
    if (SCOPE_HIERARCHY[scope] && SCOPE_HIERARCHY[scope].includes(requiredScope)) {
      return true;
    }
  }
  return false;
}

/**
 * Get the claims a user is entitled to based on granted scopes
 * @param {string} scopeString - Space-separated scopes
 * @returns {string[]} Array of claim names
 */
function getClaimsForScopes(scopeString) {
  const scopes = scopeString.split(' ');
  const claims = new Set();
  for (const scope of scopes) {
    if (SCOPE_CLAIMS[scope]) {
      SCOPE_CLAIMS[scope].forEach(c => claims.add(c));
    }
  }
  return Array.from(claims);
}

module.exports = {
  VALID_SCOPES,
  SCOPE_HIERARCHY,
  SCOPE_CLAIMS,
  validateScopes,
  filterScopes,
  hasScope,
  getClaimsForScopes,
};
