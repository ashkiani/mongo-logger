const bcrypt = require('bcrypt');
const { compactLogEntry } = require('./logCompaction');
const { makeAdminAuditRecord, adminAuditMiddleware } = require('./keyproveAdminAudit');
const { createMongoKeyproveStorage, invitationTtlMsFromEnv } = require('./keyproveStorage');
const allowedOrigins = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : [];
async function getHashedKey(key) {
    let hash;
    try {
        if (key) {
            let i = key.indexOf(":");
            if (i > 0) {
                let salt = key.slice(0, i);
                let text = key.slice(i + 1);
                hash = await bcrypt.hash(text, salt);
            }
        }
    } catch (err) {
        console.log("Error:", err);
    }
    return hash;
}

function getRequestIP(req) {
    const cf = req.headers['cf-connecting-ip'];
    const xr = req.headers['x-real-ip'];
    const xf = req.headers['x-forwarded-for'];
    const ra = req.socket.remoteAddress;
    const ip_txt = 'cf: ' + cf + ' xr: ' + xr + ' xf: ' + xf + ' ra: ' + ra
    return ip_txt;
}

async function getUserFromKey(dbClient, key, origin, allowOriginKeyless = false) {
    const userDoc = { "name": "unknown", "authorized": false, "api_env": process.env.api_env };
    try {
        // An explicitly allowed origin can use keyless access without
        // performing a password hash or a database lookup, even if a key
        // happens to be present in the request.
        const supportsKeyless = ['dev', 'test', 'prod'].includes(userDoc.api_env);
        if (allowOriginKeyless && supportsKeyless && origin && allowedOrigins.includes(origin)) {
            userDoc.authorized = true;
            userDoc.keylessEntry = true;
            return userDoc;
        }

        const hashedKey = await getHashedKey(key);
        if (hashedKey) {
            const result = await dbClient.db(process.env.DB_NAME).collection('keys').findOne({ key: hashedKey });
            if (result) {
                userDoc.name = result.user;
                const envs = result.environments;
                if (envs) {
                    if (envs.includes('*') || envs.includes(userDoc.api_env)) {
                        //sxa 7/26/2024 keys are not associated with origins at this time. uncomment the following block if that changes.
                        // const orgs = result.origins;
                        // if (orgs) {
                        //     if (orgs.includes('*') || (origin && orgs.includes(origin))) {
                        //         userDoc.authorized = true;
                        //     } else { userDoc.issue = "origin didn't match."; }
                        // } else { userDoc.issue = "origin not specified."; }
                        userDoc.authorized = true;
                    } else { userDoc.issue = "environment didn't match."; }
                } else { userDoc.issue = "environment not specified."; }
            } else {
                // A successful database lookup with no match is the only
                // case where we know the supplied key did not match a record.
                userDoc.issue = "key didn't match";
                userDoc.apiKeyLookup = 'not_found';
            }
        } else {
            if (allowOriginKeyless && supportsKeyless) {
                userDoc.issue = "no key provided. origin not recognized: " + origin;
            } else {
                userDoc.issue = allowOriginKeyless ? 'environment does not support keyless access.' : 'keyless access disabled for this route.';
            }
        }
    } catch (err) {
        console.log("Error:", err);
        userDoc.issue = err;
    }
    return userDoc;
}

/**
 * KeyProve is installed as a regular dependency but is initialized only for
 * applications that enable it. The returned instance owns enrollment and replay
 * verification, but the application supplies persistence and HTTP transport.
 */
async function createKeyproveAuth(options) {
    let imported;
    try {
        imported = await import('@ashkiani/keyprove/server');
    } catch (error) {
        throw error;
    }
    return imported.createKeyprove(options);
}

function hasSignatureHeaders(req) {
    return !!(req.headers?.signature || req.headers?.['signature-input'] ||
        req.rawHeaders?.some((name, i) => i % 2 === 0 &&
            ['signature', 'signature-input'].includes(String(name).toLowerCase())));
}

/**
 * Optional fourth parameter:
 *   authMode: 'legacy' (default), 'both', or 'keyprove'
 *   allowOriginKeyless: whether legacy origin-based keyless access is permitted (default false)
 *   invalidSignatureFallback: 'reject' (default) or 'legacy' (only in 'both')
 *   keyprove: createKeyproveAuth() instance
 *   targetUri: full, trusted external request URL (never raw Host/X-Forwarded-Host)
 *   rawBody: exact bytes received, captured before JSON parsing
 *
 * Authentication and authorization are distinct. A valid KeyProve signature
 * only grants access if the application's environment/permissions allow it.
 */
async function createLogEntryObj(req, dbClient, route, options = req.keyproveAuthOptions || {}) {
    const { authMode = 'legacy', allowOriginKeyless = false,
        invalidSignatureFallback = 'reject', keyprove, targetUri, rawBody } = options;
    if (!['legacy', 'both', 'keyprove'].includes(authMode)) throw new TypeError('Invalid authMode');
    if (typeof allowOriginKeyless !== 'boolean') throw new TypeError('allowOriginKeyless must be boolean');
    if (!['reject', 'legacy'].includes(invalidSignatureFallback)) throw new TypeError('Invalid invalidSignatureFallback');
    let user;
    const signaturePresent = hasSignatureHeaders(req);
    if (authMode !== 'legacy' && signaturePresent) {
        if (!keyprove || typeof keyprove.verifyRequest !== 'function' || typeof targetUri !== 'string' ||
            !Buffer.isBuffer(rawBody)) throw new TypeError('KeyProve verification requires keyprove, trusted targetUri and rawBody');
        try {
            const identity = await keyprove.verifyRequest({ method: req.method, targetUri,
                headers: req.headers, rawHeaders: req.rawHeaders, rawBody });
            // 'record' comes from the application's storage callback; do not
            // trust client-supplied email/name/permissions in the HTTP request.
            const record = identity.record || {};
            const environments = record.environments;
            const allowed = !Array.isArray(environments) ||
                environments.includes('*') || environments.includes(process.env.api_env);
            user = { name: record.name || identity.subject || 'unknown',
                subject: identity.subject, keyId: identity.keyId, authenticated: true,
                authMethod: 'keyprove', authorized: allowed, api_env: process.env.api_env };
            if (!allowed) user.issue = "environment didn't match.";
        } catch (error) {
            if (authMode === 'both' && invalidSignatureFallback === 'legacy') {
                user = await getUserFromKey(dbClient, req.body?.key, req.headers?.origin, allowOriginKeyless);
            } else {
                user = { name: 'unknown', authorized: false, authenticated: false,
                    authMethod: 'keyprove', api_env: process.env.api_env,
                    issue: 'KeyProve verification failed.' };
            }
        }
    } else if (authMode === 'keyprove') {
        user = { name: 'unknown', authorized: false, authenticated: false,
            authMethod: 'keyprove', api_env: process.env.api_env, issue: 'KeyProve signature required.' };
    } else {
        user = await getUserFromKey(dbClient, req.body?.key, req.headers?.origin, allowOriginKeyless);
        if (authMode !== 'legacy') user.authMethod = user.keylessEntry ? 'origin' : req.body?.key ? 'api-key' : 'none';
    }
    return { route, user, ip: getRequestIP(req),
        request: { body: req.body, headers: req.headers }, req_time: new Date() };
}

async function writeLogObj(logEntry, dbClient, dbName, colName) {
    try {
        if (logEntry) {
            // Keep an entered key only after a completed key lookup proved
            // that no registered key matched. In every other case (including
            // an authorized origin, a valid key denied for its environment,
            // or a database error) redact it before writing the log.
            // Copy the document so logging never changes req.body in-place.
            const retainInvalidKey = logEntry.user?.apiKeyLookup === 'not_found' &&
                logEntry.user.authorized === false;
            const request = logEntry.request || {};
            const body = request.body;
            let loggedBody = body;
            if (body && typeof body === 'object' && !Array.isArray(body)) {
                loggedBody = { ...body };
                if (Object.prototype.hasOwnProperty.call(loggedBody, 'key') && !retainInvalidKey) {
                    loggedBody.key = 'API key removed for logging purposes. The key was not stored in the database.';
                }
            }
            const safeLogEntry = { ...logEntry, request: { ...request, body: loggedBody } };
            const result = await dbClient.db(dbName).collection(colName).insertOne(safeLogEntry);
            console.log(`New req logged with the following id: ${result.insertedId}`);
        }
    } catch (err) {
        console.log("Error:");
        console.log(err);
    }
}

module.exports = {
    createLogEntryObj,
    createKeyproveAuth,
    writeLogObj,
    compactLogEntry,
    makeAdminAuditRecord,
    adminAuditMiddleware,
    createMongoKeyproveStorage,
    invitationTtlMsFromEnv
};