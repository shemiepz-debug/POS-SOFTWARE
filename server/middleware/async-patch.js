'use strict';
// Automatically catches rejected Promises from Express 4 async route handlers
// and forwards them to Express error middleware instead of crashing Node (502).
const Layer = require('express/lib/router/layer');

if (!Layer.prototype.__asyncPatched) {
  const origHandleRequest = Layer.prototype.handle_request;
  Layer.prototype.handle_request = function handle_request(req, res, next) {
    const fn = this.handle;
    if (fn.length > 3) {
      return origHandleRequest.call(this, req, res, next);
    }
    try {
      const ret = fn(req, res, next);
      if (ret && typeof ret.then === 'function') {
        ret.catch((err) => next(err));
      }
    } catch (err) {
      next(err);
    }
  };
  Layer.prototype.__asyncPatched = true;
}
