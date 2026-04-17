const rateLimit = require('express-rate-limit');
const config = require('../config');

/**
 * Rate limiter for the token endpoint
 * Prevents brute-force attacks on client credentials and auth codes
 */
const tokenRateLimit = rateLimit({
  windowMs: config.rateLimitWindowMs,
  max: config.rateLimitMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'rate_limit_exceeded',
    error_description: 'Too many token requests. Please try again later.',
  },
  keyGenerator: (req) => {
    // Rate limit by client_id if present, otherwise by IP
    return req.body?.client_id || req.ip;
  },
});

/**
 * General API rate limiter
 */
const apiRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'rate_limit_exceeded',
    error_description: 'Too many requests. Please try again later.',
  },
});

module.exports = { tokenRateLimit, apiRateLimit };
