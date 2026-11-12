'use strict';

const HOURS_TO_MS = 60 * 60 * 1000;
const KEYPROVE_DEFAULT_INVITATION_HOURS = 24;
const KEYPROVE_MAX_INVITATION_HOURS = 30 * 24;

// KeyProve accepts an invitationTtlMs option. Fail fast on bad configuration
// rather than silently issuing invitations with an unintended lifetime.
function invitationTtlMsFromEnv(value = process.env.KEYPROVE_INVITATION_TTL_HOURS) {
  if (value === undefined) return KEYPROVE_DEFAULT_INVITATION_HOURS * HOURS_TO_MS;
  const text = String(value).trim();
  const hours = Number(text);
  const milliseconds = hours * HOURS_TO_MS;
  if (!text || !Number.isFinite(hours) || !Number.isSafeInteger(milliseconds) ||
      milliseconds < 1000 || hours > KEYPROVE_MAX_INVITATION_HOURS) {
    throw new Error('KEYPROVE_INVITATION_TTL_HOURS must be a positive duration up to 720 hours (30 days)');
  }
  return milliseconds;
}

// Store MongoDB dates next to the KeyProve record, not inside its value.
// KeyProve still receives its original numeric timestamps unchanged.
function mongoDateFields(value) {
  const createdAt = Number.isSafeInteger(value?.createdAt) ? value.createdAt : Date.now();
  const fields = { createdAtDate: new Date(createdAt) };
  if (Number.isSafeInteger(value?.expiresAt)) {
    fields.expiresAtDate = new Date(value.expiresAt);
  }
  return fields;
}

/**
 * KeyProve stores records in the application's database but owns the protocol.
 * One document per record. _id uniqueness prevents overwrites; findOneAndDelete
 * must be atomic in the configured MongoDB deployment.
 */
function createMongoKeyproveStorage(db, { collectionName = 'keys' } = {}) {
  const collection = db.collection(collectionName);
  const idOf = (type, id) => `${type}:${id}`;
  return {
    async save(type, id, value) {
      try {
        await collection.insertOne({ _id: idOf(type, id), value, ...mongoDateFields(value) });
      } catch (err) {
        console.error(`KeyProve save (${type}) failed:`, err);
        throw err;
      }
    },
    async get(type, id) {
      try {
        const record = await collection.findOne({ _id: idOf(type, id) });
        return record ? record.value : null;
      } catch (err) {
        console.error(`KeyProve get (${type}) failed:`, err);
        throw err;
      }
    },
    async consume(type, id) {
      try {
        const record = await collection.findOneAndDelete({ _id: idOf(type, id) });
        return record ? record.value : null;
      } catch (err) {
        console.error(`KeyProve consume (${type}) failed:`, err);
        throw err;
      }
    }
  };
}

module.exports = { createMongoKeyproveStorage, invitationTtlMsFromEnv };
