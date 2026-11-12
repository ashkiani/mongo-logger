'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { compactLogEntry, makeAdminAuditRecord, adminAuditMiddleware, createMongoKeyproveStorage, invitationTtlMsFromEnv } = require('../index');

test('small responses retain their original logged structure', () => {
  const entry = { route: 'version', response: { status: 200, data: { version: '1.0.0' } } };
  assert.strictEqual(compactLogEntry(entry, { maxResponseBytes: 1000 }), entry);
});

test('large response is previewed in MongoDB log, but original response stays intact', () => {
  const originalData = { libraries: [{ content: 'a'.repeat(300) }] };
  const originalEntry = { user: { authorized: true }, route: 'fe_init',
    request: { body: { key: 'example' } }, response: { status: 200, data: originalData } };
  const saved = compactLogEntry(originalEntry, { maxResponseBytes: 100 });
  assert.equal(saved.response.data, JSON.stringify(originalData).slice(0, 20));
  assert.equal(saved.response.truncation.originalBytes, Buffer.byteLength(JSON.stringify(originalData)));
  assert.equal(saved.response.truncation.maxBytes, 100);
  assert.match(saved.response.truncation.reason, /full response was sent to client/);
  assert.equal(saved.response.status, 200);
  assert.deepEqual(saved.request, originalEntry.request);
  assert.deepEqual(originalEntry.response.data, originalData);
  assert.equal(typeof originalEntry.response.truncation, 'undefined');
});

test('response size threshold uses bytes', () => {
  const entry = { response: { status: 200, data: '🎉'.repeat(30) } };
  assert.equal(typeof compactLogEntry(entry, { maxResponseBytes: 100 }).response.data, 'string');
  assert.ok(compactLogEntry(entry, { maxResponseBytes: 100 }).response.truncation);
});

test('missing response data and unserializable response are handled', () => {
  const empty = { route: 'help', response: { status: 204 } };
  assert.strictEqual(compactLogEntry(empty), empty);
  const circular = {}; circular.self = circular;
  const out = compactLogEntry({ response: { status: 200, data: circular } });
  assert.match(out.response.data, /omitted/);
});

test('admin invitation attempt logs status and metadata, never admin or invitation secrets', () => {
  const req = { method: 'POST',
    originalUrl: '/api/keyprove/admin/invite?adminToken=should-not-be-kept',
    body: { email: 'target@example.com', adminToken: 'admin-secret', invitationToken: 'invite-secret' },
    headers: { authorization: 'Bearer admin-secret', cookie: 'session=secret',
      'x-forwarded-for': '198.51.100.10', 'user-agent': 'Mozilla/5.0' },
    socket: { remoteAddress: '10.0.0.2' } };
  const record = makeAdminAuditRecord(req, { statusCode: 403 },
    'invitation_attempt', 10, '/api/keyprove/admin/invite');
  assert.equal(record.audit.outcome, 'rejected');
  assert.equal(record.audit.targetEmail, 'target@example.com');
  assert.equal(record.response.status, 403);
  assert.equal(record.ip, '10.0.0.2');
  assert.equal(record.user.authorized, false);
  assert.equal(record.request.forwardedForUnverified, '198.51.100.10');
  assert.doesNotMatch(JSON.stringify(record), /admin-secret|invite-secret|session=secret|should-not-be-kept/);
  assert.equal(record.request.body, undefined);
  assert.equal(record.response.data, undefined);
});

test('admin page view is not mistaken for admin authentication', () => {
  const req = { method: 'GET', headers: {}, socket: { remoteAddress: '127.0.0.1' } };
  const record = makeAdminAuditRecord(req, { statusCode: 200 },
    'admin_page_view', 1, '/api/keyprove/admin');
  assert.equal(record.audit.outcome, 'viewed');
  assert.equal(record.user.authorized, false);
});

test('admin auditing writes after response finish, including failed invitation attempts', async () => {
  const logs = [];
  const middleware = adminAuditMiddleware({ action: 'invitation_attempt',
    path: '/api/keyprove/admin/invite', now: () => 300,
    writeLog: record => { logs.push(record); } });
  const req = { method: 'POST', body: { adminToken: 'DO-NOT-STORE' }, headers: {} };
  const res = new EventEmitter(); res.statusCode = 500;
  let forwarded = false;
  middleware(req, res, () => { forwarded = true; });
  assert.equal(forwarded, true);
  assert.equal(logs.length, 0);
  res.emit('finish');
  assert.equal(logs.length, 1);
  assert.equal(logs[0].audit.outcome, 'error');
  assert.doesNotMatch(JSON.stringify(logs[0]), /DO-NOT-STORE/);
});


test('shared invitation TTL parser uses KeyProve default and validates configured hours', () => {
  assert.equal(invitationTtlMsFromEnv(undefined), 86_400_000);
  assert.equal(invitationTtlMsFromEnv('0.5'), 1_800_000);
  assert.equal(invitationTtlMsFromEnv('720'), 2_592_000_000);
  for (const value of ['', 'abc', '0', '721', '-1']) {
    assert.throws(() => invitationTtlMsFromEnv(value), /KEYPROVE_INVITATION_TTL_HOURS/);
  }
});

test('shared MongoDB adapter retains values, adds dates and consumes records atomically', async () => {
  const records = new Map();
  const collection = {
    async insertOne(doc) {
      if (records.has(doc._id)) throw new Error('duplicate');
      records.set(doc._id, structuredClone(doc));
    },
    async findOne({ _id }) { return records.get(_id) ?? null; },
    async findOneAndDelete({ _id }) {
      const record = records.get(_id) ?? null;
      records.delete(_id);
      return record;
    }
  };
  const storage = createMongoKeyproveStorage({ collection(name) {
    assert.equal(name, 'keys'); return collection;
  } });
  const value = { email: 'one@example.com', expiresAt: 1794438801070 };
  await storage.save('invitation', 'one', value);
  const saved = records.get('invitation:one');
  assert(saved.createdAtDate instanceof Date);
  assert.equal(saved.expiresAtDate.getTime(), value.expiresAt);
  assert.deepEqual(saved.value, value);
  assert.deepEqual(await storage.get('invitation', 'one'), value);
  assert.deepEqual(await storage.consume('invitation', 'one'), value);
  assert.equal(await storage.consume('invitation', 'one'), null);
  await storage.save('publicKey', 'two', { createdAt: 1794438669219 });
  assert.equal(records.get('publicKey:two').createdAtDate.getTime(), 1794438669219);
});
