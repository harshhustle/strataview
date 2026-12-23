const jwt = require('jsonwebtoken');
exports.requireAuth = (req, res, next) => {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY);
    next();
  } catch (e) {
    res.status(401).end();
  }
};
