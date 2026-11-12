'use strict';

const DEFAULT_MAX_RESPONSE_BYTES = 8192;
const PREVIEW_CHARACTERS = 20;
let invalidLimitWarned = false;

/** Limit the data saved to MongoDB. Never modify the response sent to a client. */
function compactLogEntry(logEntry, options = {}) {
  if (!logEntry || typeof logEntry !== 'object' || !logEntry.response ||
      !Object.prototype.hasOwnProperty.call(logEntry.response, 'data')) {
    return logEntry;
  }
  const configured = options.maxResponseBytes ?? process.env.LOG_RESPONSE_MAX_BYTES;
  let limit = configured === undefined || configured === ''
    ? DEFAULT_MAX_RESPONSE_BYTES : Number(configured);
  if (!Number.isSafeInteger(limit) || limit <= 0) {
    if (!invalidLimitWarned) {
      console.warn('Invalid LOG_RESPONSE_MAX_BYTES; using default limit of 8192 bytes.');
      invalidLimitWarned = true;
    }
    limit = DEFAULT_MAX_RESPONSE_BYTES;
  }

  let serialized;
  try {
    serialized = JSON.stringify(logEntry.response.data);
  } catch (_) {
    // Unserializable values cannot safely be retained in MongoDB logs.
    return {
      ...logEntry,
      response: { ...logEntry.response, data: '[omitted: cannot serialize response]',
        truncation: { reason: 'Response could not be serialized for logging.' } }
    };
  }
  if (serialized === undefined) return logEntry;
  const originalBytes = Buffer.byteLength(serialized, 'utf8');
  if (originalBytes <= limit) return logEntry;
  return {
    ...logEntry,
    response: {
      ...logEntry.response,
      data: serialized.slice(0, PREVIEW_CHARACTERS),
      truncation: {
        reason: 'Response exceeded log size limit; full response was sent to client.',
        originalBytes,
        maxBytes: limit,
        previewCharacters: PREVIEW_CHARACTERS
      }
    }
  };
}

module.exports = { compactLogEntry };
