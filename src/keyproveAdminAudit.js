'use strict';

function safeHeader(value) {
  return typeof value === 'string' ? value.replace(/[\r\n\x00-\x1f\x7f]/g, ' ').slice(0, 200) : undefined;
}

/** These records intentionally never contain request/response bodies or secrets. */
function makeAdminAuditRecord(req, res, action, elapsedMs, path) {
  const status = res.statusCode;
  const invitation = action === 'invitation_attempt';
  const succeeded = status >= 200 && status < 300;
  const outcome = status >= 500 ? 'error'
    : invitation ? (succeeded ? 'issued' : 'rejected')
      : (succeeded ? 'viewed' : 'failed');
  const targetEmail = invitation && typeof req.body?.email === 'string'
    ? req.body.email.trim().slice(0, 254) : undefined;
  return {
    route: 'keyprove_admin',
    req_time: new Date(),
    user: {
      name: 'unknown',
      authMethod: invitation ? 'admin-token' : 'none',
      // Viewing the admin page does not prove administrator identity.
      authorized: invitation && succeeded,
      api_env: process.env.api_env
    },
    ip: req.socket?.remoteAddress ?? req.ip ?? null,
    request: {
      method: req.method,
      path,
      userAgent: safeHeader(req.headers?.['user-agent']),
      // Only an unverified hint, not the authenticated source IP.
      forwardedForUnverified: safeHeader(req.headers?.['x-forwarded-for'])
    },
    response: { status },
    audit: {
      action,
      outcome,
      durationMs: Math.max(0, Math.round(elapsedMs)),
      ...(targetEmail ? { targetEmail } : {})
    }
  };
}

function adminAuditMiddleware({ action, path, writeLog, now = () => Date.now() }) {
  if (typeof writeLog !== 'function') throw new TypeError('writeLog must be a function');
  return (req, res, next) => {
    const start = now();
    res.once('finish', () => {
      const record = makeAdminAuditRecord(req, res, action, now() - start, path);
      try {
        Promise.resolve(writeLog(record)).catch(error => {
          console.error('KeyProve admin audit logging failed:', error);
        });
      } catch (error) {
        console.error('KeyProve admin audit logging failed:', error);
      }
    });
    next();
  };
}

module.exports = { makeAdminAuditRecord, adminAuditMiddleware };
