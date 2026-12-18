const jwt = require('jsonwebtoken');

exports.issue = (username) => jwt.sign({ sub: username }, process.env.JWT_SECRET, { algorithm: 'HS256' });
