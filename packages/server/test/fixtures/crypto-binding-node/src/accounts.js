const crypto = require('crypto');
const tokens = require('./tokens');

function hashPassword(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 600000, 32, 'sha256');
}

exports.register = (req, res) => {
  const salt = crypto.randomBytes(16);
  res.json({ hash: hashPassword(req.body.password, salt).toString('hex') });
};

exports.login = (req, res) => {
  res.json({ token: tokens.issue(req.body.username) });
};
