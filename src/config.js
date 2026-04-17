require('dotenv').config();

module.exports = {
  port: parseInt(process.env.PORT, 10) || 3001,
  issuer: process.env.ISSUER || 'http://localhost:3001',
  sessionSecret: process.env.SESSION_SECRET || 'dev-secret-change-in-production',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:3001',
  nodeEnv: process.env.NODE_ENV || 'development',

  // Token lifetimes (seconds)
  accessTokenTTL: 3600,        // 1 hour
  refreshTokenTTL: 86400 * 30, // 30 days
  authCodeTTL: 600,            // 10 minutes
  idTokenTTL: 3600,            // 1 hour

  // Key storage
  keysDir: require('path').join(__dirname, '..', '.keys'),

  // Database
  dbPath: require('path').join(__dirname, '..', 'data', 'oauth.db'),

  // Rate limiting
  rateLimitWindowMs: 15 * 60 * 1000, // 15 minutes
  rateLimitMax: 100,
};
