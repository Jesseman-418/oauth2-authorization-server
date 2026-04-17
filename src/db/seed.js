/**
 * Database seeder - creates demo user and client
 * Run: npm run seed
 */
const { initDatabase } = require('./init');

async function seed() {
  await initDatabase();

  // Models must be required after DB init
  const { User, Client } = require('./models');

  console.log('\n[Seed] Creating demo user and client...\n');

  // Create demo user
  try {
    const user = User.create({
      username: 'demo',
      password: 'password123',
      email: 'demo@example.com',
      name: 'Demo User',
      role: 'user',
    });
    console.log('[Seed] User created:');
    console.log('  Username: demo');
    console.log('  Password: password123');
    console.log(`  ID: ${user.id}`);
  } catch (err) {
    if (err.message && err.message.includes('UNIQUE')) {
      console.log('[Seed] Demo user already exists, skipping...');
    } else {
      throw err;
    }
  }

  // Create admin user
  try {
    const admin = User.create({
      username: 'admin',
      password: 'admin123456',
      email: 'admin@example.com',
      name: 'Admin User',
      role: 'admin',
    });
    console.log('\n[Seed] Admin user created:');
    console.log('  Username: admin');
    console.log('  Password: admin123456');
    console.log(`  ID: ${admin.id}`);
  } catch (err) {
    if (err.message && err.message.includes('UNIQUE')) {
      console.log('[Seed] Admin user already exists, skipping...');
    } else {
      throw err;
    }
  }

  // Create demo OAuth client (public - for browser app)
  try {
    const client = Client.create({
      name: 'Demo SPA',
      redirectUris: ['http://localhost:3001/demo/callback.html', 'http://localhost:3001/demo'],
      allowedScopes: 'openid profile email offline_access read write',
      grantTypes: 'authorization_code refresh_token',
      isConfidential: false,
    });
    console.log('\n[Seed] Public client created (Demo SPA):');
    console.log(`  Client ID: ${client.id}`);
    console.log('  Redirect URIs: http://localhost:3001/demo/callback.html, http://localhost:3001/demo');
    console.log('  Type: Public (no secret)');
  } catch (err) {
    console.error('[Seed] Error creating public client:', err.message);
  }

  // Create confidential client (for server-to-server)
  try {
    const confidentialClient = Client.create({
      name: 'Backend Service',
      redirectUris: ['http://localhost:3001/callback'],
      allowedScopes: 'openid profile email offline_access read write admin',
      grantTypes: 'authorization_code client_credentials refresh_token',
      isConfidential: true,
    });
    console.log('\n[Seed] Confidential client created (Backend Service):');
    console.log(`  Client ID: ${confidentialClient.id}`);
    console.log(`  Client Secret: ${confidentialClient.secret}`);
    console.log('  Type: Confidential');
  } catch (err) {
    console.error('[Seed] Error creating confidential client:', err.message);
  }

  console.log('\n[Seed] Done! Save the client IDs/secrets above.\n');
  process.exit(0);
}

seed().catch(err => {
  console.error('Seed error:', err);
  process.exit(1);
});
