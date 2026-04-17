/**
 * RFC 6749 compliant error handler
 *
 * OAuth 2.0 defines specific error codes:
 * - invalid_request
 * - invalid_client
 * - invalid_grant
 * - unauthorized_client
 * - unsupported_grant_type
 * - invalid_scope
 * - access_denied
 * - unsupported_response_type
 * - server_error
 * - temporarily_unavailable
 */

class OAuthError extends Error {
  constructor(error, description, statusCode = 400, state = null) {
    super(description);
    this.error = error;
    this.error_description = description;
    this.statusCode = statusCode;
    this.state = state;
  }

  toJSON() {
    const obj = {
      error: this.error,
      error_description: this.error_description,
    };
    if (this.state) {
      obj.state = this.state;
    }
    return obj;
  }
}

/**
 * Express error handling middleware
 */
function errorHandler(err, req, res, _next) {
  // Handle known OAuth errors
  if (err instanceof OAuthError) {
    return res.status(err.statusCode).json(err.toJSON());
  }

  // Log unexpected errors
  console.error('[Error]', err.message, err.stack);

  // Return generic server error (don't leak internals)
  return res.status(500).json({
    error: 'server_error',
    error_description: 'An unexpected error occurred',
  });
}

module.exports = { OAuthError, errorHandler };
