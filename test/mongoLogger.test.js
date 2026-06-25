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
        createRequest({ key: `${salt}:${text}` }),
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
        createRequest({ key: `${salt}:${text}` }),
        dbClient,
        'test-route'
    );

    assert.equal(logEntry.user.authorized, false);
    assert.equal(logEntry.user.issue, "key didn't match");
});

test('createLogEntryObj allows keyless access from a configured origin', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({}, 'https://allowed.example'),
        createDbClient(),
        'test-route'
    );

    assert.equal(logEntry.user.authorized, true);
    assert.equal(logEntry.user.keylessEntry, true);
});

test('createLogEntryObj rejects keyless access from an unknown origin', async () => {
    const logEntry = await mongoLogger.createLogEntryObj(
        createRequest({}, 'https://unknown.example'),
        createDbClient(),
        'test-route'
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

test('writeLogObj preserves an unrecognized API key for diagnostic logging', async () => {
    let insertedDocument;
    const logEntry = {
        user: { authorized: false },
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
