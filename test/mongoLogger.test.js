'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcrypt');

process.env.DB_NAME = 'test-db';
process.env.api_env = 'test';
process.env.ALLOWED_ORIGINS = 'https://allowed.example';

const mongoLogger = require('../index');

function createRequest(body = {}, origin = 'https://allowed.example') {
    return {
        body,
        headers: {
            origin,
            'cf-connecting-ip': '203.0.113.10',
            'x-real-ip': '203.0.113.11',
            'x-forwarded-for': '203.0.113.12'
        },
        socket: {
            remoteAddress: '127.0.0.1'
        }
    };
}

function createDbClient({ keyResult = null, onInsert } = {}) {
    return {
        db(dbName) {
            assert.equal(dbName, 'test-db');
            return {
                collection(collectionName) {
                    if (collectionName === 'keys') {
                        return {
                            async findOne() {
                                return keyResult;
                            }
                        };
                    }

                    return {
                        async insertOne(document) {
                            if (onInsert) {
                                onInsert(document, collectionName);
                            }
                            return { insertedId: 'test-log-id' };
                        }
                    };
                }
            };
        }
    };
}

test('createLogEntryObj authorizes a valid API key with bcrypt 6', async () => {
    const text = 'test-secret';
    const salt = await bcrypt.genSalt(4);
    const hashedKey = await bcrypt.hash(text, salt);
    const dbClient = {
        db(dbName) {
            assert.equal(dbName, 'test-db');
            return {
                collection(collectionName) {
                    assert.equal(collectionName, 'keys');
                    return {
                        async findOne(query) {
                            assert.deepEqual(query, { key: hashedKey });
                            return {
                                user: 'Test User',
                                environments: ['test']
                            };
                        }
                    };
                }
            };
        }
    };

    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({ key: `${salt}:${text}` }, 'https://unallowed.example'),
        dbClient,
        'test-route'
    );

    assert.equal(logEntry.route, 'test-route');
    assert.equal(logEntry.user.name, 'Test User');
    assert.equal(logEntry.user.authorized, true);
    assert.equal(logEntry.user.api_env, 'test');
    assert.ok(logEntry.req_time instanceof Date);
});

test('createLogEntryObj rejects an API key that is not in MongoDB', async () => {
    const text = 'unknown-secret';
    const salt = await bcrypt.genSalt(4);
    const dbClient = createDbClient();

    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({ key: `${salt}:${text}` }, 'https://unallowed.example'),
        dbClient,
        'test-route'
    );

    assert.equal(logEntry.user.authorized, false);
    assert.equal(logEntry.user.issue, "key didn't match");
});

test('createLogEntryObj allows keyless access from a configured origin only when opted in', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({}, 'https://allowed.example'),
        createDbClient(),
        'test-route',
        { allowOriginKeyless: true }
    );

    assert.equal(logEntry.user.authorized, true);
    assert.equal(logEntry.user.keylessEntry, true);
});

test('createLogEntryObj rejects keyless access from an unknown origin', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({}, 'https://unknown.example'),
        createDbClient(),
        'test-route',
        { allowOriginKeyless: true }
    );

    assert.equal(logEntry.user.authorized, false);
    assert.match(logEntry.user.issue, /origin not recognized/);
});

test('createLogEntryObj includes the available request IP headers', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest(),
        createDbClient(),
        'test-route'
    );

    assert.equal(
        logEntry.ip,
        'cf: 203.0.113.10 xr: 203.0.113.11 xf: 203.0.113.12 ra: 127.0.0.1'
    );
});

test('writeLogObj removes an authorized API key before inserting the log', async () => {
    let insertedDocument;
    let insertedCollection;
    const logEntry = {
        user: { authorized: true },
        request: { body: { key: 'secret-key', value: 'kept' } }
    };

    const originalLog = console.log;
    console.log = () => {};
    try {
        await mongoLogger.writeLogObj(
            logEntry,
            createDbClient({
                onInsert(document, collectionName) {
                    insertedDocument = document;
                    insertedCollection = collectionName;
                }
            }),
            'test-db',
            'logs'
        );
    } finally {
        console.log = originalLog;
    }

    assert.equal(insertedCollection, 'logs');
    assert.equal(insertedDocument.request.body.value, 'kept');
    assert.equal(
        insertedDocument.request.body.key,
        'API key removed for logging purposes. The key was not stored in the database.'
    );
});

test('writeLogObj preserves a key only when a completed database lookup found no match', async () => {
    let insertedDocument;
    const logEntry = {
        user: { authorized: false, issue: "key didn't match", apiKeyLookup: 'not_found' },
        request: { body: { key: 'unrecognized-key' } }
    };

    const originalLog = console.log;
    console.log = () => {};
    try {
        await mongoLogger.writeLogObj(
            logEntry,
            createDbClient({
                onInsert(document) {
                    insertedDocument = document;
                }
            }),
            'test-db',
            'logs'
        );
    } finally {
        console.log = originalLog;
    }

    assert.equal(insertedDocument.request.body.key, 'unrecognized-key');
});


test('allowed-origin keyless entry skips hashing and database lookup even when key is provided', async () => {
    const originalLog = console.log;
    let lookups = 0;
    const dbClient = {
        db() {
            lookups++;
            throw new Error('allowed-origin path must not reach the database');
        }
    };
    console.log = () => { throw new Error('allowed-origin path must not attempt a bcrypt hash'); };
    try {
        const logEntry = await mongoLogger.createLogEntryObj(
            createRequest({ key: 'not-even-a-valid-bcrypt-key' }, 'https://allowed.example'),
            dbClient, 'test-route', { allowOriginKeyless: true });
        assert.equal(logEntry.user.authorized, true);
        assert.equal(logEntry.user.keylessEntry, true);
        assert.equal(lookups, 0);
    } finally {
        console.log = originalLog;
    }
});

test('disabling keyless access still validates a key even for an allowed origin', async () => {
    const text = 'key-check-required';
    const salt = await bcrypt.genSalt(4);
    const key = `${salt}:${text}`;
    let lookups = 0;
    const dbClient = createDbClient({ keyResult: { user: 'Allowed User', environments: ['test'] } });
    const originalDb = dbClient.db.bind(dbClient);
    dbClient.db = (...args) => {
        const db = originalDb(...args);
        const originalCollection = db.collection;
        db.collection = (name) => {
            const col = originalCollection(name);
            if (name === 'keys') {
                const find = col.findOne;
                col.findOne = async (...findArgs) => { lookups++; return find(...findArgs); };
            }
            return col;
        };
        return db;
    };
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({ key }, 'https://allowed.example'), dbClient, 'test-route',
        { allowOriginKeyless: false });
    assert.equal(logEntry.user.authorized, true);
    assert.equal(logEntry.user.name, 'Allowed User');
    assert.equal(lookups, 1);
});

test('writeLogObj redacts unauthorized keys unless lookup confirms a mismatch', async () => {
    const cases = [
        { user: { authorized: false, issue: 'environment didn\'t match.' }, label: 'valid key denied for environment' },
        { user: { authorized: false, issue: 'no key provided. origin not recognized' }, label: 'origin denied' },
        { user: { authorized: false, issue: 'db unavailable' }, label: 'database error' },
        { user: { authorized: false, authMethod: 'keyprove', issue: 'KeyProve verification failed.' }, label: 'bad signature' },
        { user: { authorized: true, keylessEntry: true }, label: 'keyless authorized' },
        { user: { authorized: true }, label: 'authorized key' },
    ];
    for (const {user, label} of cases) {
        let stored;
        const originalBody = { key: 'potentially-valid-secret', payload: label };
        const logEntry = { user, request: { body: originalBody } };
        const originalLog = console.log;
        console.log = () => {};
        try {
            await mongoLogger.writeLogObj(logEntry, createDbClient({ onInsert: d => { stored = d; } }), 'test-db', 'logs');
        } finally {
            console.log = originalLog;
        }
        assert.notEqual(stored.request.body.key, originalBody.key, label);
        assert.equal(stored.request.body.payload, label);
        assert.equal(originalBody.key, 'potentially-valid-secret', 'logging must not mutate original req.body');
    }
});

test('unknown key lookup is flagged and its raw value is available for diagnostic logs', async () => {
    const salt = await bcrypt.genSalt(4);
    const key = `${salt}:definitely-not-registered`;
    const dbClient = createDbClient();
    const entry = await mongoLogger.createLogEntryObj(
        createRequest({ key }, 'https://unknown.example'), dbClient, 'test-route');
    assert.equal(entry.user.authorized, false);
    assert.equal(entry.user.apiKeyLookup, 'not_found');
    let stored;
    const originalLog = console.log;
    console.log = () => {};
    try {
        await mongoLogger.writeLogObj(entry, createDbClient({ onInsert: d => { stored = d; } }), 'test-db', 'logs');
    } finally {
        console.log = originalLog;
    }
    assert.equal(stored.request.body.key, key);
});


test('default denies origin-keyless access even when the origin is allowlisted', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({}, 'https://allowed.example'), createDbClient(), 'test-route');
    assert.equal(logEntry.user.authorized, false);
    assert.notEqual(logEntry.user.keylessEntry, true);
    assert.equal(logEntry.user.issue, 'keyless access disabled for this route.');
});

test('default checks a supplied API key despite allowlisted origin', async () => {
    const salt = await bcrypt.genSalt(4);
    const key = `${salt}:unregistered-key`;
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({ key }, 'https://allowed.example'), createDbClient(), 'test-route');
    assert.equal(logEntry.user.authorized, false);
    assert.notEqual(logEntry.user.keylessEntry, true);
    assert.equal(logEntry.user.apiKeyLookup, 'not_found');
});
