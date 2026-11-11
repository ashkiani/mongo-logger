'use strict';
const { test, before } = require('node:test');
const assert = require('node:assert/strict');
process.env.ALLOWED_ORIGINS = 'https://allowed.example';
const logger = require('../index');

let keyprove;
before(async () => { keyprove = await import('@ashkiani/keyprove/browser'); });

function req(body, signatureHeaders = {}, origin = 'https://allowed.example') {
  const headers = { origin, ...Object.fromEntries(
    Object.entries(signatureHeaders).map(([name, value]) => [name.toLowerCase(), value])) };
  if (!headers['content-type']) headers['content-type'] = 'application/json';
  return { method: 'POST', url: '/private', originalUrl: '/private', headers,
    rawHeaders: Object.entries(headers).flatMap(([key, value]) => [key, value]),
    body, socket: { remoteAddress: '127.0.0.1' } };
}
const dummyDb = { db: () => ({ collection: () => ({ findOne: async () => null }) }) };

async function setup() {
  process.env.api_env = 'dev';
  const { createMemoryStorage } = await import('@ashkiani/keyprove/server');
  const auth = await logger.createKeyproveAuth({
    expectedOrigin: 'http://localhost:9999',
    adminToken: 'strong-admin-secret', storage: createMemoryStorage()
  });
  const invite = await auth.issueRegistrationToken({ email: 'alice@example.com', adminToken: 'strong-admin-secret' });
  const pending = await auth.startRegistration({ email: 'alice@example.com', invitationToken: invite.token,
    origin: 'http://localhost:9999' });
  const created = await keyprove.generateCredential({ email: 'alice@example.com', password: 'a-very-long-secure-password' });
  const signature = await keyprove.signEnrollment({ email: 'alice@example.com', origin: pending.origin,
    token: pending.token, challenge: pending.challenge, publicKey: created.publicKey, privateKey: created.privateKey });
  await auth.finishRegistration({ email: 'alice@example.com', token: pending.token,
    challenge: pending.challenge, publicKey: created.publicKey, signature });
  const keyId = await keyprove.keyIdFromPublicKey(created.publicKey);
  const signed = async (body = '{"message":"hello"}') => {
    const challenge = await auth.issueChallenge(keyId);
    const result = await keyprove.signRequest({ url: 'http://localhost:9999/private', method: 'POST',
      nonce: challenge.nonce, body, publicKey: created.publicKey, privateKey: created.privateKey });
    return { result, request: req(JSON.parse(body), result.headers), body: Buffer.from(body) };
  };
  return { auth, signed };
}

test('new KeyProve instance enrolls a key and mongo-logger authenticates the signed request', async () => {
  const { auth, signed } = await setup();
  const { request, body } = await signed();
  const options = { authMode: 'both', keyprove: auth, targetUri: 'http://localhost:9999/private',
    rawBody: body, allowOriginKeyless: false };
  const entry = await logger.createLogEntryObj(request, dummyDb, 'private', options);
  assert.equal(entry.user.authorized, true);
  assert.equal(entry.user.authMethod, 'keyprove');
  assert.equal(entry.user.name, 'alice@example.com');
  const replay = await logger.createLogEntryObj(request, dummyDb, 'private', options);
  assert.equal(replay.user.authorized, false);
});

test('tampered signed body is rejected and strict mode rejects missing signatures', async () => {
  const { auth, signed } = await setup();
  const { request } = await signed();
  const options = { authMode: 'both', keyprove: auth, targetUri: 'http://localhost:9999/private',
    rawBody: Buffer.from('{"message":"modified"}'), allowOriginKeyless: false };
  assert.equal((await logger.createLogEntryObj(request, dummyDb, 'private', options)).user.authorized, false);
  const missing = await logger.createLogEntryObj(req({}), dummyDb, 'private', {
    authMode: 'keyprove', keyprove: auth, targetUri: 'http://localhost:9999/private', rawBody: Buffer.alloc(0) });
  assert.equal(missing.user.authorized, false);
});

test('allowed-origin keyless behavior can be explicitly preserved or disabled in both mode', async () => {
  process.env.api_env = 'dev';
  process.env.ALLOWED_ORIGINS = 'https://allowed.example';
  // ALLOWED_ORIGINS is read once during library initialization in legacy code.
  // The test runner also invokes this with the original mongo-logger tests.
  const request = req({});
  const accepted = await logger.createLogEntryObj(request, dummyDb, 'private', {
    authMode: 'both', allowOriginKeyless: true });
  const rejected = await logger.createLogEntryObj(request, dummyDb, 'private', {
    authMode: 'both', allowOriginKeyless: false });
  assert.equal(accepted.user.authorized, true);
  assert.equal(rejected.user.authorized, false);
});

test('malformed signature cannot fall back without explicit policy', async () => {
  const request = req({}, { signature: 'bad', 'signature-input': 'bad' });
  const opts = { authMode: 'both', keyprove: { verifyRequest() { throw new Error('bad'); } },
    targetUri: 'http://localhost:9999/private', rawBody: Buffer.alloc(0) };
  assert.equal((await logger.createLogEntryObj(request, dummyDb, 'private', opts)).user.authorized, false);
  assert.equal((await logger.createLogEntryObj(request, dummyDb, 'private', {
    ...opts, invalidSignatureFallback: 'legacy', allowOriginKeyless: true })).user.authorized, true);
});


test('both mode keeps allowed-origin keyless entry ahead of incorrect API keys', async () => {
  const entry = await logger.createLogEntryObj(req({ key: 'invalid-key' }), dummyDb, 'private', {
    authMode: 'both', allowOriginKeyless: true });
  assert.equal(entry.user.authorized, true);
  assert.equal(entry.user.keylessEntry, true);
  assert.equal(entry.user.apiKeyLookup, undefined);
});
