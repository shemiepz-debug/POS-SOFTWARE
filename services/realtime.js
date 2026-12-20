'use strict';

// Lightweight in-memory Server-Sent Events (SSE) broadcaster.
// Supports both legacy shopId channels and multi-tenant `tenantId:branchId` channels.
const listeners = new Map();

function subscribeChannel(channel, res, meta) {
  let set = listeners.get(channel);
  if (!set) {
    set = new Set();
    listeners.set(channel, set);
  }
  const client = { res, ...(meta || {}) };
  set.add(client);
  return () => {
    set.delete(client);
    if (set.size === 0) listeners.delete(channel);
  };
}

function broadcastChannel(channel, eventName, payload) {
  const set = listeners.get(channel);
  if (!set || set.size === 0) return 0;
  const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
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

// Legacy shop-level wrappers (100% backward compatible)
function subscribe(shopId, res, deviceId) {
  return subscribeChannel(`shop:${shopId}`, res, { deviceId: deviceId || '' });
}

function broadcast(shopId, payload) {
  return broadcastChannel(`shop:${shopId}`, 'update', payload);
}

function activeCount(shopId) {
  const set = listeners.get(`shop:${shopId}`) || listeners.get(shopId);
  return set ? set.size : 0;
}

module.exports = {
  subscribe,
  broadcast,
  subscribeChannel,
  broadcastChannel,
  activeCount
};
