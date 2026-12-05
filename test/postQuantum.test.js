'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const logger = require('../index');
const origin = 'http://localhost:9999';
const email = 'pq@example.com';
const adminToken = 'strong-admin-secret';
const classical = 'ecdsa-p256-sha256';
const pqAlgorithms = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];
const dummyDb = { db() { throw new Error('Signed requests must not look up legacy API keys'); } };

// Exercise the real Mongo Logger adapter with a collection double, not a live DB.
function storageFixture() {
  const records = new Map();
  const storage = logger.createMongoKeyproveStorage({ collection() {
    return {
      async insertOne(doc) {
        assert.ok(!records.has(doc._id), 'record IDs are unique');
        records.set(doc._id, structuredClone(doc));
      },
      async findOne({ _id }) { return structuredClone(records.get(_id) || null); },
      async findOneAndDelete({ _id }) {
        const doc = records.get(_id);
        records.delete(_id);
        return structuredClone(doc || null);
      }
    };
  } });
  return { storage, records };
}

async function makeAuth(t, options) {
  const fixture = storageFixture();
  try {
    const auth = await logger.createKeyproveAuth({ ...options, storage: fixture.storage,
      adminToken, expectedOrigin: origin });
    return { auth, ...fixture };
  } catch (err) {
    // Native PQ support is optional on older runtimes, but unexpected errors fail.
    if (Number(process.versions.node.split('.')[0]) < 24 &&
        /Native ml-dsa-\d+ verification is unavailable/.test(err.message)) {
      t.skip('Native ML-DSA unavailable on this older Node.js runtime');
      return null;
    }
    throw err;
  }
}

async function enroll(auth, algorithm, expectedPolicy, { finish = true } = {}) {
  const browser = await import('@ashkiani/keyprove/browser');
  const invitation = await auth.issueRegistrationToken({ email, adminToken });
  const pending = await auth.startRegistration({ email, invitationToken: invitation.token, origin });
  assert.deepEqual(pending.allowedAlgorithms, expectedPolicy);
  const created = await browser.generateCredential({ email, password: 'a-very-long-secure-password', algorithm });
  const signature = await browser.signEnrollment({ email, origin: pending.origin, token: pending.token,
    challenge: pending.challenge, publicKey: created.publicKey, privateKey: created.privateKey });
  const submit = () => auth.finishRegistration({ email, token: pending.token, challenge: pending.challenge,
    publicKey: created.publicKey, signature });
  if (finish) await submit();
  return { browser, created, submit, keyId: await browser.keyIdFromPublicKey(created.publicKey) };
}

async function signedRequest(auth, credential, algorithm) {
  const { browser, created, keyId } = credential;
  const challenge = await auth.issueChallenge(keyId);
  const body = '{"message":"hello"}';
  const result = await browser.signRequest({ url: `${origin}/private`, method: 'POST',
    nonce: challenge.nonce, body, publicKey: created.publicKey, privateKey: created.privateKey });
  const headers = Object.fromEntries(Object.entries(result.headers).map(([k, v]) => [k.toLowerCase(), v]));
  assert.ok(headers['signature-input'].includes(`alg="${algorithm}"`));
  const request = { method: 'POST', headers, rawHeaders: Object.entries(headers).flat(),
    body: JSON.parse(body), socket: { remoteAddress: '127.0.0.1' } };
  const options = { authMode: 'keyprove', keyprove: auth, targetUri: `${origin}/private`, rawBody: Buffer.from(body) };
  return { request, options };
}

for (const algorithm of pqAlgorithms) {
  test(`${algorithm}: Mongo Logger enrollment, persisted public key, authentication, tamper and replay rejection`, async t => {
    const fixture = await makeAuth(t, { algorithm });
    if (!fixture) return;
    const { auth, records } = fixture;
    const credential = await enroll(auth, algorithm, [algorithm]);
    const persisted = records.get(`publicKey:${credential.keyId}`);
    assert.deepEqual(persisted.value.publicKey, credential.created.publicKey);
    assert.equal(persisted.value.subject, email);
    assert.match(credential.keyId, /^jwk-sha512-/);
    assert.equal(persisted.value.publicKey.kty, 'AKP');
    const { request, options } = await signedRequest(auth, credential, algorithm);
    const tampered = await logger.createLogEntryObj(request, dummyDb, 'private', {
      ...options, rawBody: Buffer.from('{"message":"changed"}') });
    assert.equal(tampered.user.authorized, false);
    const accepted = await logger.createLogEntryObj(request, dummyDb, 'private', options);
    assert.equal(accepted.user.authorized, true);
    assert.equal(accepted.user.authenticated, true);
    assert.equal(accepted.user.authMethod, 'keyprove');
    assert.equal(accepted.user.subject, email);
    assert.equal(accepted.user.keyId, credential.keyId);
    assert.equal((await logger.createLogEntryObj(request, dummyDb, 'private', options)).user.authorized, false);
  });
}

test('mixed policy preserves preference order and authenticates both registered algorithms', async t => {
  const policy = ['ml-dsa-65', classical];
  const fixture = await makeAuth(t, { allowedAlgorithms: policy });
  if (!fixture) return;
  for (const algorithm of policy) {
    const credential = await enroll(fixture.auth, algorithm, policy);
    const { request, options } = await signedRequest(fixture.auth, credential, algorithm);
    assert.equal((await logger.createLogEntryObj(request, dummyDb, 'private', options)).user.authorized, true);
  }
});

test('post-quantum-only policy rejects classical enrollment', async t => {
  const fixture = await makeAuth(t, { algorithm: 'ml-dsa-65' });
  if (!fixture) return;
  const credential = await enroll(fixture.auth, classical, ['ml-dsa-65'], { finish: false });
  await assert.rejects(credential.submit, { code: 'INVALID_ENROLLMENT_PROOF' });
  assert.equal(fixture.records.has(`publicKey:${credential.keyId}`), false);
});
