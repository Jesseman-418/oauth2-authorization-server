const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const config = require('./config');
const { initDatabase } = require('./db/init');
const { ensureKeyPair } = require('./utils/crypto');
const { errorHandler } = require('./middleware/errorHandler');
const { apiRateLimit } = require('./middleware/rateLimit');

// Route imports
const authRoutes = require('./routes/auth');
const tokenRoutes = require('./routes/token');
const userinfoRoutes = require('./routes/userinfo');
const registerRoutes = require('./routes/register');
const clientRoutes = require('./routes/clients');
const revokeRoutes = require('./routes/revoke');
const wellknownRoutes = require('./routes/wellknown');

const app = express();

// Security Middleware
app.use(helmet({
  contentSecurityPolicy: false, // Allow inline scripts for login/consent pages
}));
app.use(cors({
  origin: config.corsOrigin,
  credentials: true,
}));
app.use(apiRateLimit);

// Body Parsing
app.use(express.json());

// Static Files
app.use('/demo', express.static(path.join(__dirname, '..', 'demo')));

// Routes

// Discovery & JWKS (no auth required)
app.use(wellknownRoutes);

// Authorization endpoints
app.use(authRoutes);

// Token endpoint
app.use(tokenRoutes);

// UserInfo endpoint
app.use(userinfoRoutes);

// Registration endpoints
app.use(registerRoutes);
app.use(clientRoutes);

// Token revocation
app.use(revokeRoutes);

// Health Check
app.get('/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Root
app.get('/', (req, res) => {
  res.json({
    name: 'OAuth 2.0 / OpenID Connect Authorization Server',
    version: '1.0.0',
    endpoints: {
      authorization: '/authorize',
      token: '/token',
      userinfo: '/userinfo',
      revocation: '/revoke',
      registration: '/register',
      client_registration: '/clients',
      discovery: '/.well-known/openid-configuration',
      jwks: '/.well-known/jwks.json',
      demo: '/demo',
      health: '/health',
    },
  });
});

// Error Handler
app.use(errorHandler);

// Async Startup
async function start() {
  await initDatabase();
  ensureKeyPair();

  app.listen(config.port, () => {
    console.log('');
    console.log('  OAuth 2.0 / OIDC Authorization Server');
    console.log('  ======================================');
    console.log(`  Server:    http://localhost:${config.port}`);
    console.log(`  Demo:      http://localhost:${config.port}/demo`);
    console.log(`  Discovery: http://localhost:${config.port}/.well-known/openid-configuration`);
    console.log(`  Env:       ${config.nodeEnv}`);
    console.log('');
  });
}

start().catch(err => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

module.exports = app;
