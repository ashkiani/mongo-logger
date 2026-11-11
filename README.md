# @ashkiani/mongo-logger

MongoDB request logging and optional authorization for Node.js applications. The original API-key method remains the default; KeyProve (RFC 9421 proof of possession) is an additional, opt-in method.

## Install

```bash
npm install @ashkiani/mongo-logger
```

KeyProve is included automatically as a regular dependency of `@ashkiani/mongo-logger`. No separate installation step is required. The existing API-key authentication remains the default; KeyProve is loaded only when `createKeyproveAuth()` is called.

## Existing API (unchanged)

```js
const mongoLogger = require('@ashkiani/mongo-logger');
const logEntry = await mongoLogger.createLogEntryObj(req, dbClient.get(), '/some/api');
if (!logEntry.user.authorized) return res.status(403).send(logEntry.user.issue);
await mongoLogger.writeLogObj(logEntry, dbClient.get(), process.env.DB_NAME, process.env.COL_LOGS);
```

API keys are read from `req.body.key` and verified against hashed entries in the MongoDB `keys` collection, with the existing environment checks. Legacy keyless allowed-origin access is retained. Configure `DB_NAME`, `api_env`, and `ALLOWED_ORIGINS` as before.

**Existing legacy behavior:** `writeLogObj()` replaces authorized API keys before logging but retains an unrecognized key for diagnostic logging. Treat that as sensitive data and restrict log access. This behavior is unchanged by the optional KeyProve integration.

## KeyProve integration

The application provides storage callbacks, its trusted externally visible request URL, and the exact raw request-body bytes. Mongo-logger uses `@ashkiani/keyprove/server` internally and returns the KeyProve workflow instance.

```js
const keyprove = await mongoLogger.createKeyproveAuth({
  storage: { save, get, consume }, // as defined by KeyProve v1
  adminToken: process.env.KEYPROVE_ADMIN_TOKEN,
  expectedOrigin: 'https://api.example.com' // optional in KeyProve
});

const logEntry = await mongoLogger.createLogEntryObj(req, dbClient.get(), '/some/api', {
  authMode: 'both',
  keyprove,
  targetUri: 'https://api.example.com' + req.originalUrl,
  rawBody: req.rawBody ?? Buffer.alloc(0),
  allowOriginKeyless: true,
  invalidSignatureFallback: 'reject'
});
```

`targetUri` must be reconstructed from **trusted server configuration and the original request URL**, never blindly from incoming `Host` or `X-Forwarded-*` headers. In Express, capture raw bytes with `express.json({ verify: (req, res, bytes) => { req.rawBody = Buffer.from(bytes); } })`. Do this before signing verification or application handlers.

| Option | Meaning |
|---|---|
| `authMode: 'legacy'` (default) | Existing API-key and allowed-origin behavior |
| `authMode: 'both'` | Accept signed requests and legacy authentication per the settings below |
| `authMode: 'keyprove'` | Only valid KeyProve signatures authenticate |
| `allowOriginKeyless` (default `true`) | Retain or disable existing allowed-origin keyless behavior when checking legacy credentials |
| `invalidSignatureFallback` (default `'reject'`) | In `both` mode, either reject invalid supplied signatures, or explicitly set `'legacy'` to try the legacy method |

If a valid signature is supplied, the stored public key and its associated account supply the identity. The result includes `user.authorized`, `user.authenticated`, `user.authMethod`, `user.subject`, and `user.keyId`. Stored `environments` permissions, if present, are checked against `api_env`. **Public-key registration requires administrator authorization; it must not be granted by possession of an Origin header.**

For complete invitation creation, enrollment, and optional login/registration pages, use the KeyProve workflow instance returned by `createKeyproveAuth()`:

```js
const result = await keyprove.handle('challenge', {
  readRequest: () => ({ method: req.method, headers: req.headers, body: JSON.stringify(req.body) }),
  sendResponse: result => res.status(result.status).set(result.headers).send(result.body)
});
```

The host selects the route and maps it to KeyProve's `admin-invite`, `registration-start`, `registration-finish`, `challenge`, page, and asset actions. KeyProve uses your storage callbacks; mongo-logger never needs a database connection for KeyProve itself.

`storage.consume(type, id)` **must be atomic across all server instances**, and `storage.save` must enforce unique IDs. In-memory KeyProve storage is appropriate only for a single-process demonstration. See [KeyProve](https://github.com/ashkiani/keyprove) for the full workflow.

## Logging

`writeLogObj(logEntry, dbClient, dbName, collectionName)` writes the structured entry to MongoDB. Consider log retention, sensitive request fields, and database access controls before deploying.

## License

MIT © Siavash Ashkiani
