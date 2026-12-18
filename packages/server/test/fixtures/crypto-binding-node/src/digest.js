const crypto = require('crypto');

exports.fingerprint = (s) => crypto.createHash('sha256').update(s).digest('hex');
