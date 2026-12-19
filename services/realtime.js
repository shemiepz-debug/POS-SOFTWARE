'use strict';

// Lightweight in-memory Server-Sent Events (SSE) broadcaster keyed by shopId.
// Works natively with Express + Railway with zero extra npm dependencies.
const listeners = new Map();

function subscribe(shopId, res, deviceId) {
  let set = listeners.get(shopId);
  if (!set) {
    set = new Set();
    listeners.set(shopId, set);
  }
  const client = { res, deviceId: deviceId || '' };
  set.add(client);
  return () => {
    set.delete(client);
    if (set.size === 0) listeners.delete(shopId);
  };
}

function broadcast(shopId, payload) {
  const set = listeners.get(shopId);
  if (!set || set.size === 0) return 0;
  const frame = `event: update\ndata: ${JSON.stringify(payload)}\n\n`;
  let sent = 0;
  for (const client of Array.from(set)) {
    try {
      client.res.write(frame);
      sent++;
    } catch (e) {
      set.delete(client);
    }
  }
  return sent;
}

function activeCount(shopId) {
  const set = listeners.get(shopId);
  return set ? set.size : 0;
}

module.exports = { subscribe, broadcast, activeCount };
