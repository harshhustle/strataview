const crypto = require('crypto');

function makeResetToken() {
  const resetToken = Math.random().toString(36).slice(2); // expect: R20
  return resetToken;
}

function makeSessionId() {
  return crypto.randomBytes(32).toString('base64url');
}

function backoffJitter() {
  const delay = Math.floor(Math.random() * 1000);
  return delay;
}

module.exports = { makeResetToken, makeSessionId, backoffJitter };
