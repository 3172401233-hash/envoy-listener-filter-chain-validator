import { makeError, ERRORS } from './errors.js';

export function ingestMetadata(initial, incoming) {
  const metadata = new Map();
  const duplicates = [];

  const put = (key, value, source) => {
    if (key === undefined || key === null || key === '') {
      return;
    }
    if (metadata.has(key)) {
      duplicates.push(
        makeError(
          ERRORS.DUPLICATE_METADATA ?? 'DUPLICATE_METADATA',
          `metadata key "${key}" 被重复写入，保留首次写入的值`,
          {
            key,
            source,
            kept: metadata.get(key),
            ignored: value
          }
        )
      );
      return;
    }
    metadata.set(key, value);
  };

  if (initial && typeof initial === 'object') {
    for (const [key, value] of Object.entries(initial)) {
      put(key, value, 'connection.metadata');
    }
  }

  if (Array.isArray(incoming)) {
    for (const entry of incoming) {
      if (entry && typeof entry === 'object') {
        put(entry.key, entry.value, entry.source ?? 'filter');
      }
    }
  } else if (incoming && typeof incoming === 'object') {
    for (const [key, value] of Object.entries(incoming)) {
      put(key, value, 'filter');
    }
  }

  return {
    metadata: Object.fromEntries(metadata),
    duplicates
  };
}

export function detectDuplicateEvents(events = []) {
  const seen = new Set();
  const duplicates = [];
  for (const event of events) {
    if (!event || typeof event !== 'object' || !event.type) {
      continue;
    }
    if (seen.has(event.type)) {
      duplicates.push(
        makeError(
          'DUPLICATE_EVENT',
          `连接事件 "${event.type}" 出现多次，只有第一次会被消费`,
          { type: event.type }
        )
      );
      continue;
    }
    seen.add(event.type);
  }
  return duplicates;
}
