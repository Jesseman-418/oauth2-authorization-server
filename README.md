# OAuth 2.0 / OpenID Connect Authorization Server

A production-quality authorization server implementing the OAuth 2.0 and OpenID Connect specifications from scratch in Node.js. Built to demonstrate deep understanding of identity protocols, token lifecycle management, and security best practices.

## What This Demonstrates

- **OAuth 2.0 Authorization Framework** (RFC 6749) - Complete implementation of authorization code and client credentials flows
- **Proof Key for Code Exchange** (RFC 7636) - PKCE support for public clients (SPAs, mobile apps)
- **OpenID Connect Core 1.0** - ID Tokens, UserInfo endpoint, Discovery, and JWKS
- **Token Rotation & Revocation** (RFC 7009) - Refresh token rotation with reuse detection
- **JWT Signing with RS256** - Auto-generated RSA-2048 key pairs, published via JWKS
- **Role-Based Access Control** - Admin, User, Viewer roles with scope-based permissions
- **Security Hardening** - Rate limiting, bcrypt password hashing, CSRF protection via state, Helmet headers

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Client Application                        │
│                    (React SPA / Server / Mobile)                 │
└──────────┬──────────────────────────────────┬───────────────────┘
           │                                  │
           │ 1. GET /authorize                │ 4. GET /userinfo
           │    (+ PKCE challenge)            │    (Bearer token)
           │                                  │
┌──────────▼──────────────────────────────────▼───────────────────┐
│                     Express.js Server (:3001)                    │
│                                                                  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────┐ │
│  │  Middleware  │  │   Routes    │  │      Utilities          │ │
│  │             │  │             │  │                         │ │
│  │ • Auth      │  │ • /authorize│  │ • JWT (RS256)           │ │
│  │ • Rate Limit│  │ • /token    │  │ • PKCE validation       │ │
│  │ • Helmet    │  │ • /userinfo │  │ • Scope management      │ │
│  │ • CORS      │  │ • /revoke   │  │ • Crypto (key gen)      │ │
│  │ • Errors    │  │ • /register │  │                         │ │
│  │  (RFC 6749) │  │ • /clients  │  │                         │ │
│  │             │  │ • /.well-   │  │                         │ │
│  │             │  │   known/*   │  │                         │ │
│  └─────────────┘  └──────┬──────┘  └─────────────────────────┘ │
│                          │                                      │
│                 ┌────────▼────────┐    ┌──────────────────┐     │
│                 │  SQLite (WAL)   │    │  .keys/          │     │
│                 │                 │    │                  │     │
│                 │ • users         │    │ • private.pem    │     │
│                 │ • clients       │    │ • public.pem     │     │
│                 │ • auth_codes    │    │ • kid.txt        │     │
│                 │ • refresh_tokens│    │                  │     │
│                 │ • revoked_tokens│    └──────────────────┘     │
│                 │ • consents      │                              │
│                 └─────────────────┘                              │
└─────────────────────────────────────────────────────────────────┘
```

## Authorization Code Flow with PKCE

```
┌──────┐                                    ┌──────────┐                    ┌──────┐
│Client│                                    │Auth Server│                    │ User │
└──┬───┘                                    └────┬─────┘                    └──┬───┘
   │                                             │                             │
   │  1. Generate code_verifier + challenge      │                             │
   │─────────────────────────────────────────────>│                             │
   │  GET /authorize?response_type=code           │                             │
   │  &client_id=...&code_challenge=...           │                             │
   │  &state=...&nonce=...                        │                             │
   │                                             │  2. Show login page         │
   │                                             │────────────────────────────>│
   │                                             │                             │
   │                                             │  3. Username + Password     │
   │                                             │<────────────────────────────│
   │                                             │                             │
   │                                             │  4. Show consent screen     │
   │                                             │────────────────────────────>│
   │                                             │                             │
   │                                             │  5. Allow / Deny            │
   │                                             │<────────────────────────────│
   │                                             │                             │
   │  6. Redirect: ?code=...&state=...           │                             │
   │<─────────────────────────────────────────────│                             │
   │                                             │                             │
   │  7. POST /token                             │                             │
   │     grant_type=authorization_code            │                             │
   │     &code=...&code_verifier=...             │                             │
   │─────────────────────────────────────────────>│                             │
   │                                             │                             │
   │  8. { access_token, id_token,               │                             │
   │       refresh_token }                        │                             │
   │<─────────────────────────────────────────────│                             │
   │                                             │                             │
   │  9. GET /userinfo (Bearer token)            │                             │
   │─────────────────────────────────────────────>│                             │
   │                                             │                             │
   │  10. { sub, name, email, ... }              │                             │
   │<─────────────────────────────────────────────│                             │
```

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/.well-known/openid-configuration` | GET | OIDC Discovery document |
| `/.well-known/jwks.json` | GET | JSON Web Key Set (public keys) |
| `/authorize` | GET | Authorization endpoint (renders login/consent) |
| `/authorize/login` | POST | Process login form |
| `/authorize/consent` | POST | Process consent decision |
| `/token` | POST | Token endpoint (all grant types) |
| `/userinfo` | GET | OpenID Connect UserInfo |
| `/register` | POST | User registration |
| `/clients` | POST | OAuth client registration |
| `/revoke` | POST | Token revocation (RFC 7009) |
| `/health` | GET | Health check |
| `/demo` | GET | Interactive demo application |

## Supported Grant Types

| Grant Type | Use Case |
|-----------|----------|
| `authorization_code` | Web apps, SPAs (with PKCE), mobile apps |
| `client_credentials` | Server-to-server / machine-to-machine |
| `refresh_token` | Token renewal with rotation |

## Quick Start

```bash
# Clone and install
git clone https://github.com/Jesseman-418/oauth2-authorization-server.git
cd oauth2-authorization-server
npm install

# Create environment file
cp .env.example .env

# Seed demo data (creates test users and OAuth clients)
npm run seed

# Start the server
npm start

# Open the demo app
open http://localhost:3001/demo
```

### Seed Output

The seed command creates:
- **Demo user**: `demo` / `password123` (role: user)
- **Admin user**: `admin` / `admin123456` (role: admin)
- **Public client**: For the browser demo app (no secret)
- **Confidential client**: For server-to-server (with secret)

Copy the Client ID from the seed output and paste it into the demo app.

## API Usage Examples

### Register a User
```bash
curl -X POST http://localhost:3001/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"securepass123","email":"alice@example.com","name":"Alice"}'
```

### Register an OAuth Client
```bash
curl -X POST http://localhost:3001/clients \
  -H "Content-Type: application/json" \
  -d '{"name":"My App","redirect_uris":["http://localhost:3000/callback"],"is_confidential":true}'
```

### Client Credentials Flow
```bash
curl -X POST http://localhost:3001/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=CLIENT_ID&client_secret=CLIENT_SECRET&scope=read write"
```

### Refresh Token
```bash
curl -X POST http://localhost:3001/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token&refresh_token=REFRESH_TOKEN&client_id=CLIENT_ID"
```

### Call UserInfo
```bash
curl -H "Authorization: Bearer ACCESS_TOKEN" http://localhost:3001/userinfo
```

### Revoke a Token
```bash
curl -X POST http://localhost:3001/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=REFRESH_TOKEN&token_type_hint=refresh_token"
```

## Running Tests

```bash
# Start the server in one terminal
npm start

# Run tests in another terminal
npm test
```

## Security Considerations

### Implemented
- **RS256 JWT signing** - RSA-2048 key pairs, auto-generated, never exposed via API
- **PKCE (RFC 7636)** - Mandatory for public clients, prevents authorization code interception
- **Refresh token rotation** - Each refresh issues a new token; old token is invalidated
- **Token reuse detection** - If a revoked refresh token is reused, the entire token family is revoked (breach containment)
- **bcrypt password hashing** - Cost factor 12 for passwords, 10 for client secrets
- **Rate limiting** - Token endpoint rate-limited per client_id, general API rate limiting
- **CSRF protection** - State parameter validation in authorization flow
- **Helmet headers** - Security headers (X-Frame-Options, X-Content-Type-Options, etc.)
- **CORS** - Configurable origin whitelist
- **Single-use authorization codes** - Codes are marked used immediately upon exchange
- **Authorization code expiry** - 10-minute TTL on authorization codes
- **Scope-based access control** - Token scopes restrict API access
- **RBAC** - Role hierarchy (admin > user > viewer) enforced at middleware level

### Production Recommendations
- Use HTTPS (TLS termination via reverse proxy)
- Rotate RSA keys periodically (key rotation with multiple JWKS entries)
- Add session management (httpOnly cookies for login state)
- Implement PKCE as mandatory for all clients (not just public)
- Add token introspection endpoint (RFC 7662)
- Add dynamic client registration authentication
- Store refresh tokens encrypted at rest
- Add audit logging for all authorization events
- Implement account lockout after failed login attempts
- Add CSP headers for login/consent pages

## Project Structure

```
oauth2-server/
├── package.json
├── README.md
├── .gitignore
├── .env.example
├── src/
│   ├── index.js              # Express server entry point
│   ├── config.js             # Environment-based configuration
│   ├── db/
│   │   ├── init.js           # SQLite schema & connection
│   │   ├── models.js         # User, Client, AuthCode, Token CRUD
│   │   └── seed.js           # Demo data seeder
│   ├── routes/
│   │   ├── auth.js           # /authorize (login + consent flow)
│   │   ├── token.js          # /token (all grant types)
│   │   ├── userinfo.js       # /userinfo (OIDC)
│   │   ├── register.js       # /register (user creation)
│   │   ├── clients.js        # /clients (client registration)
│   │   ├── revoke.js         # /revoke (RFC 7009)
│   │   └── wellknown.js      # Discovery + JWKS
│   ├── middleware/
│   │   ├── authenticate.js   # Bearer token + scope/role validation
│   │   ├── rateLimit.js      # Token endpoint rate limiting
│   │   └── errorHandler.js   # RFC 6749 error responses
│   ├── utils/
│   │   ├── jwt.js            # RS256 sign/verify/decode
│   │   ├── pkce.js           # PKCE challenge verification
│   │   ├── crypto.js         # Key generation, hashing
│   │   └── scopes.js         # Scope validation & hierarchy
│   └── views/
│       ├── login.html        # OAuth login page
│       └── consent.html      # OAuth consent screen
├── demo/
│   └── index.html            # React demo app (CDN, no build step)
└── tests/
    └── oauth.test.js         # Integration tests
```

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Runtime | Node.js 18+ |
| Framework | Express.js |
| Database | SQLite via better-sqlite3 (WAL mode) |
| JWT | jsonwebtoken (RS256) |
| Password Hashing | bcryptjs (cost 12) |
| Key Generation | Node.js crypto (RSA-2048) |
| Demo Frontend | React 18 (CDN, no build step) |

## RFCs Implemented

- [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) - The OAuth 2.0 Authorization Framework
- [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) - Proof Key for Code Exchange (PKCE)
- [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009) - OAuth 2.0 Token Revocation
- [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517) - JSON Web Key (JWK)
- [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519) - JSON Web Token (JWT)
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)

## License

MIT
