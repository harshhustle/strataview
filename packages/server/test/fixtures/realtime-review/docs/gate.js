const { check } = require('./check');
exports.gate = async (s, next) => { if (await check(s.handshake.headers['x-api-key'])) next(); else next(new Error('no')); };
